"""Actual default Root socket/receive startup; no diagnostic tuning commands."""
from pathlib import Path
import sys

from batch_common import write_fixture
import root_io as base

prefix = base.prefix.replace('typedef int clib_error_t;\n', '').replace(
    'typedef struct {u32 file_descriptor, polling_thread_index; uword private_data;} clib_file_t;',
    'typedef struct clib_file_s clib_file_t; typedef int clib_error_t;\n'
    'struct clib_file_s {u32 file_descriptor,polling_thread_index;uword private_data;'
    'clib_error_t *(*read_function)(clib_file_t*);clib_error_t *(*error_function)(clib_file_t*);char *description;};')
seams = r'''
static int product_root_nfqueue_last_errno, closed, configured, file_added, file_main;
static int fake_socket(int domain,int type,int protocol){
 assert(domain==AF_NETLINK && type==(SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK) && protocol==NETLINK_NETFILTER);return 27;
}
static int fake_bind(int fd,const struct sockaddr *address,socklen_t size){
 assert(fd==27 && size==sizeof(struct sockaddr_nl) && address->sa_family==AF_NETLINK);return 0;
}
static int fake_close(int fd){assert(fd==27);closed++;return 0;}
#define socket fake_socket
#define bind fake_bind
#define close fake_close
static void product_root_nfqueue_warn_errno(const char *s){assert(s);}
static int product_nfqueue_configure(int fd,u32 queue,u32 family,u32 maxlen){
 assert(fd==27 && queue==176 && family==4 && maxlen==4096);configured++;return 1;
}
static clib_error_t *product_root_nfqueue_error_ready(clib_file_t *file){(void)file;return 0;}
#define format(...) ((char *)"default-root-lane")
#define pointer_to_uword(p) ((uword)(p))
#define PRODUCT_ROOT_NFQUEUE_FLAGS (NFQA_CFG_F_UID_GID|NFQA_CFG_F_FAIL_OPEN)
static u32 clib_file_add(int *main,clib_file_t *file){
 assert(main==&file_main && file->file_descriptor==27 && file->polling_thread_index==1);
 assert(file->read_function==product_root_nfqueue_read_ready && file->error_function==product_root_nfqueue_error_ready);
 assert(file->description);file_added++;return 17;
}
'''
production = ''.join(base.function(name) for name in (
    'product_root_nfqueue_reset_lane', 'product_root_nfqueue_open_lane'))
main = r'''
static void startup(void){
 memset(&product_root_nfqueue_main,0,sizeof(product_root_nfqueue_main));
 product_root_nfqueue_main.generation=42;product_root_nfqueue_main.lane_count=1;
 product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[0];
 product_root_nfqueue_reset_lane(lane,0,176,2);
 lane->generation=42;lane->queue_maxlen=PRODUCT_ROOT_DEFAULT_QUEUE_MAXLEN;
 u32 indices[PRODUCT_ROOT_RECEIVE_TOTAL];
 for(u32 i=0;i<PRODUCT_ROOT_RECEIVE_TOTAL;i++){indices[i]=i;memset(&buffers[i],0,sizeof(buffers[i]));buffers[i].ref_count=1;}
 assert(product_root_receive_pool_init(&lane->receive_pool,42,indices));
 assert(lane->receive_pool.normal_capacity==128 && lane->receive_pool.normal_free==128 && lane->receive_pool.reserve_free==8);
 assert(lane->read_budget==16);
 gets=sets=closed=configured=file_added=physical_reads=publications=queued=next_id=0;
 controls=fail_get=fail_set=malformed_get=0;receive_error=EAGAIN;socket_capacity=212992;socket_cap=8*1024*1024;
}
int main(void){
 for(unsigned lifetime=0;lifetime<2;lifetime++){
  startup();product_root_nfqueue_main_t *nm=&product_root_nfqueue_main;
  product_root_nfqueue_lane_t *lane=&nm->lanes[0];
  assert(product_root_nfqueue_open_lane(nm,lane));
  assert(lane->read_budget==16 && lane->rcvbuf_requested==1048576 && lane->rcvbuf_effective==2097152);
  assert(lane->listener_ready && lane->socket_ready && nm->ready_lane_mask==1 && file_added==1 && configured==1);
  clib_file_t file={.file_descriptor=27,.polling_thread_index=1,.private_data=(uword)lane};
  remaining=20;assert(!product_root_nfqueue_read_ready(&file));
  assert(physical_reads==16 && remaining==4 && queued==16 && lane->pending_count==16);
  for(u32 i=0;i<2*PRODUCT_ROOT_NFQUEUE_PENDING_CAPACITY;i++)if(lane->pending[i].active){
   product_root_nfqueue_pending_t *p=&lane->pending[i];
   product_root_nfqueue_pending_deactivate(nm,lane,p);product_root_nfqueue_return_receive(lane,p->receive_slot,p->buffer_index);
  }
  assert(!lane->pending_count && !lane->receive_pool.outstanding && lane->receive_pool.normal_free==128);
 }
 startup();fail_set=1;
 assert(!product_root_nfqueue_open_lane(&product_root_nfqueue_main,&product_root_nfqueue_main.lanes[0]));
 assert(closed==1 && !configured && !file_added && !product_root_nfqueue_main.ready_lane_mask);
 assert(!product_root_nfqueue_main.lanes[0].socket_ready && product_root_nfqueue_main.lanes[0].fd==-1);
 startup();fail_get=2;
 assert(!product_root_nfqueue_open_lane(&product_root_nfqueue_main,&product_root_nfqueue_main.lanes[0]));
 assert(sets==1 && closed==1 && !configured && !file_added && !product_root_nfqueue_main.ready_lane_mask);
 assert(!product_root_nfqueue_main.lanes[0].rcvbuf_effective);
 startup();socket_cap=262144;
 assert(product_root_nfqueue_open_lane(&product_root_nfqueue_main,&product_root_nfqueue_main.lanes[0]));
 assert(product_root_nfqueue_main.lanes[0].rcvbuf_requested==1048576 && product_root_nfqueue_main.lanes[0].rcvbuf_effective==524288);
 puts("PASS actual default startup/restart:128+8 loans,16-read callbacks,1MiB request/actual readback,pre-listener failures and capped capacity visibility");
}
'''


if __name__ == "__main__":
    write_fixture(Path(sys.argv[1]),
                  prefix + base.types + base.deps + base.helpers +
                  base.graph + base.production + seams + production + main)
