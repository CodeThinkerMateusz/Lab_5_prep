#define _XOPEN_SOURCE 700
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <ftw.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <errno.h>
#include <time.h>
#include <stdbool.h>
#include <limits.h>

#define MAX_PATH 4096
#define MAXFD 20
#define MIN_THREADS 4
#define MAX_THREADS 16
#define UPLOAD_SLOTS 3
#define UPDATE_COUNT 5
#define THRESHOLD 1000

#define ERR(source) (perror(source), fprintf(stderr, "%s:%d\n", __FILE__, __LINE__), exit(EXIT_FAILURE))


typedef struct {
    char *output_path;
    int pipe_fd[2];
    int verified_count;
} ScanContext;

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int total_bytes;
    bool attack_mode;
    bool shutdown;
} CentralCounter;

typedef struct {
    int thread_id;
    int num_threads;
    CentralCounter *counter;
    pthread_barrier_t *barrier;
    sem_t *upload_sem;
} ThreadArgs;


static volatile sig_atomic_t sig_received = 0;
static volatile sig_atomic_t sig_type = 0;


void signal_handler(int sig) {
    sig_received = 1;
    sig_type = sig;
}

void setup_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    
    if (sigaction(SIGINT, &sa, NULL) == -1) ERR("sigaction SIGINT");
    if (sigaction(SIGUSR1, &sa, NULL) == -1) ERR("sigaction SIGUSR1");
}


bool check_verified(const char *filepath) {
    FILE *f = fopen(filepath, "r");
    if (!f) return false;
    
    char line[256];
    bool verified = false;
    
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "status:") && strstr(line, "verified")) {
            verified = true;
            break;
        }
    }
    
    fclose(f);
    return verified;
}

/* Thread storage for nftw */
static __thread ScanContext *current_ctx = NULL;

int nftw_callback(const char *fpath, const struct stat *sb, int typeflag, struct FTW *ftwbuf) {
    (void)sb;
    (void)ftwbuf;
    
    if (typeflag != FTW_F) return 0;
    
    if (check_verified(fpath)) {
       
        const char *filename = strrchr(fpath, '/');
        if (filename == NULL) {
            filename = fpath;
        } else {
            filename++;
        }
        
        // creating  symlink 
        char symlink_path[MAX_PATH];
        snprintf(symlink_path, sizeof(symlink_path), "%s/%s", 
                 current_ctx->output_path, filename);
        
        if (symlink(fpath, symlink_path) == -1) {
            if (errno == EEXIST) {
                fprintf(stderr, "ERROR: Duplicate filename: %s\n", filename);
            } else {
                perror("symlink");
            }
        } else {
            current_ctx->verified_count++;
        }
    } else {
        //send  logger  through pipe 
        size_t len = strlen(fpath);
        if (write(current_ctx->pipe_fd[1], fpath, len) != len) {
            ERR("write to pipe");
        }
        if (write(current_ctx->pipe_fd[1], "\n", 1) != 1) {
            ERR("write newline");
        }
    }
    
    return 0;
}


void run_logger(int read_fd) {
    char buffer[MAX_PATH];
    ssize_t n;
    int pos = 0;
    
    while ((n = read(read_fd, buffer + pos, 1)) > 0) {
        if (buffer[pos] == '\n') {
            buffer[pos] = '\0';
            printf("LOGGER: Unverified file at %s\n", buffer);
            pos = 0;
        } else {
            pos++;
            if (pos >= MAX_PATH - 1) {
                buffer[pos] = '\0';
                printf("LOGGER: Unverified file at %s\n", buffer);
                pos = 0;
            }
        }
    }
    
    close(read_fd);
    exit(EXIT_SUCCESS);
}


void *worker_thread(void *arg) {
    ThreadArgs *args = (ThreadArgs *)arg;
    int updates = 0;
    
    srand(time(NULL) + args->thread_id * 1000);
    
    while (updates < UPDATE_COUNT) {
        if (sig_received && sig_type == SIGINT) {
            pthread_exit(NULL);
        }
        
        usleep(100000); // 100ms symulacja pobierania
        
        int bytes = 10 + rand() % 91; // 10-100
        
        pthread_mutex_lock(&args->counter->mutex);
        
        // if attack 
        if (args->counter->attack_mode && (rand() % 100) < 20) {
            printf("THREAD %d: CORRUPTION DETECTED\n", args->thread_id);
            pthread_mutex_unlock(&args->counter->mutex);
            continue;
        }
        
        // aktualization 
        args->counter->total_bytes += bytes;
        int total = args->counter->total_bytes;
        printf("THREAD %d: TOTAL BYTES %d\n", args->thread_id, total);
        
        //  end 
        if (total > THRESHOLD && !args->counter->shutdown) {
            args->counter->shutdown = true;
            pthread_cond_broadcast(&args->counter->cond);
        }
        
        pthread_mutex_unlock(&args->counter->mutex);
        
        updates++;
    }
    
    // Bariere 
    pthread_barrier_wait(args->barrier);
    
    // Sprawdź czy trzeba kończyć
    pthread_mutex_lock(&args->counter->mutex);
    while (!args->counter->shutdown && args->counter->total_bytes <= THRESHOLD) {
        pthread_cond_wait(&args->counter->cond, &args->counter->mutex);
    }
    bool should_continue = args->counter->total_bytes > THRESHOLD || args->counter->shutdown;
    pthread_mutex_unlock(&args->counter->mutex);
    
    if (should_continue) {
        sem_wait(args->upload_sem);
        printf("THREAD %d: UPLOADING...\n", args->thread_id);
        usleep(200000); // 200ms
        sem_post(args->upload_sem);
    }
    
    return NULL;
}



void cleanup_directory(const char *path) {
    char cmd[MAX_PATH + 20];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", path);
    system(cmd);
}



int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <archive_path> <num_threads>\n", argv[0]);
        exit(EXIT_FAILURE);
    }
    
    char *archive_path = argv[1];
    int num_threads = atoi(argv[2]);
    
    if (num_threads < MIN_THREADS || num_threads > MAX_THREADS) {
        fprintf(stderr, "Number of threads must be between %d and %d\n", MIN_THREADS, MAX_THREADS);
        exit(EXIT_FAILURE);
    }
    
    setup_signals();
    
    // setup dirs
    mkdir("output", 0777);
    char output_path[] = "output/processed";
    if (mkdir(output_path, 0777) == -1 && errno != EEXIST) {
        ERR("mkdir output/processed");
    }
    
// part  1      
    ScanContext ctx;
    ctx.output_path = output_path;
    ctx.verified_count = 0;
    
    if (pipe(ctx.pipe_fd) == -1) ERR("pipe");
    
    pid_t logger_pid = fork();
    if (logger_pid == -1) ERR("fork");
    
    if (logger_pid == 0) {
        // loger 
        close(ctx.pipe_fd[1]);
        run_logger(ctx.pipe_fd[0]);
    }
    
    //files scanning  
    close(ctx.pipe_fd[0]);
    current_ctx = &ctx;
    
    if (nftw(archive_path, nftw_callback, MAXFD, FTW_PHYS) == -1) {
        ERR("nftw");
    }
    
    close(ctx.pipe_fd[1]);
    waitpid(logger_pid, NULL, 0);
    
    if (sig_received && sig_type == SIGINT) {
        cleanup_directory(output_path);
        printf("CLEAN EXIT\n");
        return EXIT_SUCCESS;
    }
    
    // part 3/4
    
    CentralCounter counter;
    pthread_mutex_init(&counter.mutex, NULL);
    pthread_cond_init(&counter.cond, NULL);
    counter.total_bytes = 0;
    counter.attack_mode = false;
    counter.shutdown = false;
    
    pthread_barrier_t barrier;
    pthread_barrier_init(&barrier, NULL, num_threads);
    
    sem_t upload_sem;
    sem_init(&upload_sem, 0, UPLOAD_SLOTS);
    
    pthread_t *threads = malloc(num_threads * sizeof(pthread_t));
    ThreadArgs *thread_args = malloc(num_threads * sizeof(ThreadArgs));
    
    for (int i = 0; i < num_threads; i++) {
        thread_args[i].thread_id = i;
        thread_args[i].num_threads = num_threads;
        thread_args[i].counter = &counter;
        thread_args[i].barrier = &barrier;
        thread_args[i].upload_sem = &upload_sem;
        
        if (pthread_create(&threads[i], NULL, worker_thread, &thread_args[i]) != 0) {
            ERR("pthread_create");
        }
    }
    
    
    // part 5 
    //signals 
    while (true) {
        sleep(1);
        
        if (sig_received) {
            if (sig_type == SIGINT) {
                // end sig 
                pthread_mutex_lock(&counter.mutex);
                counter.shutdown = true;
                pthread_cond_broadcast(&counter.cond);
                pthread_mutex_unlock(&counter.mutex);
                break;
            } else if (sig_type == SIGUSR1) {
                //attack sig 
                pthread_mutex_lock(&counter.mutex);
                counter.attack_mode = true;
                pthread_mutex_unlock(&counter.mutex);
                sig_received = 0;
            }
        }
        
        //if  all finished  
        pthread_mutex_lock(&counter.mutex);
        if (counter.shutdown) {
            pthread_mutex_unlock(&counter.mutex);
            break;
        }
        pthread_mutex_unlock(&counter.mutex);
    }
    
    //join 
    for (int i = 0; i < num_threads; i++) {
        pthread_join(threads[i], NULL);
    }
    
// calcualte  result  
    if (sig_type == SIGINT) {
        cleanup_directory(output_path);
        printf("CLEAN EXIT\n");
    } else {
        printf("MISSION ACCOMPLISHED. TOTAL DATA: %d\n", counter.total_bytes);
    }
    
    //clean
    pthread_barrier_destroy(&barrier);
    sem_destroy(&upload_sem);
    pthread_mutex_destroy(&counter.mutex);
    pthread_cond_destroy(&counter.cond);
    free(threads);
    free(thread_args);
    
    return EXIT_SUCCESS;
}