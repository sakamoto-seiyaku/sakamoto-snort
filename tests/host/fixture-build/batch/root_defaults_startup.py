"""Actual default Root socket/receive startup; no diagnostic tuning commands."""
from pathlib import Path
import sys

from batch_common import write_fixture
import root_io as base

prefix = base.prefix.replace('typedef int clib_error_t;\n', '').replace(
    'typedef struct {u32 file_descriptor, polling_thread_index; uword private_data;} clib_file_t;',
    'typedef struct clib_file_s clib_file_t; typedef int clib_error_t;\n'
    'struct clib_file_s {u32 file_descriptor,polling_thread_index;u16 dont_close;uword private_data;'
    'clib_error_t *(*read_function)(clib_file_t*);clib_error_t *(*error_function)(clib_file_t*);char *description;};')
seams = r'''
#include <sys/mman.h>
#include <stdlib.h>
#define PRODUCT_ROOT_NFQUEUE_DEFAULT_LANES 4
static int product_root_nfqueue_last_errno, closed, configured, file_added, file_main;
#define clib_warning(...) assert(0)
static void vlib_buffer_free(vlib_main_t *v,u32 *indices,u32 count){
 assert(v==&vm && indices && count==PRODUCT_ROOT_RECEIVE_TOTAL);
}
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
static int product_nfqueue_configure(int fd,u32 queue,u32 family,u32 maxlen,u32 flags,u32 copy_range){
 assert(flags==(NFQA_CFG_F_UID_GID|NFQA_CFG_F_FAIL_OPEN|
   (product_root_nfqueue_main.lanes[0].staging?NFQA_CFG_F_GSO:0)));
 assert(copy_range==product_root_nfqueue_main.lanes[0].copy_range);
 assert(fd==27 && queue==176 && family==4 && maxlen==4096);configured++;return 1;
}
static clib_error_t *product_root_nfqueue_error_ready(clib_file_t *file){(void)file;return 0;}
#define format(...) ((char *)"default-root-lane")
#define pointer_to_uword(p) ((uword)(p))
#define PRODUCT_ROOT_NFQUEUE_FLAGS (NFQA_CFG_F_UID_GID|NFQA_CFG_F_FAIL_OPEN)
static u32 clib_file_add(int *main,clib_file_t *file){
 assert(main==&file_main && file->file_descriptor==27 && file->polling_thread_index==1 && file->dont_close==1);
 assert(file->read_function==product_root_nfqueue_read_ready && file->error_function==product_root_nfqueue_error_ready);
 assert(file->description);file_added++;return 17;
}
'''
production = ''.join(base.function(name) for name in (
    'product_root_nfqueue_lanes_from_env', 'product_root_nfqueue_reset_lane', 'product_root_nfqueue_open_lane',
    'product_root_nfqueue_restore_withheld', 'product_root_nfqueue_release_pool'))
main = r'''
static void startup(void){
 memset(&product_root_nfqueue_main,0,sizeof(product_root_nfqueue_main));
 product_root_nfqueue_main.generation=42;product_root_nfqueue_main.lane_count=1;
 product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[0];
 product_root_nfqueue_reset_lane(lane,0,176,2,2);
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
 const char *per="SAKAMOTO_PRODUCT_ROOT_NFQUEUE_QUEUES_PER_FAMILY";
 const char *total="SAKAMOTO_PRODUCT_ROOT_NFQUEUE_LANES";
 assert(!unsetenv(per) && !unsetenv(total) && product_root_nfqueue_lanes_from_env()==4);
 for(u32 n=1;n<=4;n++){
  char value[]={(char)('0'+n),0};
  assert(!setenv(per,value,1) && product_root_nfqueue_lanes_from_env()==2*n);
  for(u32 i=0;i<2*n;i++){
   product_root_nfqueue_lane_t *l=&product_root_nfqueue_main.lanes[i];
   product_root_nfqueue_reset_lane(l,i,176+i,n,n);
   assert(l->family_lane==i%n && l->worker_index==i%n && l->ip_family==(i<n?4:6));
   assert(l->queue_id==176+i && l->receive_target==2);
  }
 }
 assert(!setenv(total,"4",1) && !product_root_nfqueue_lanes_from_env());
 assert(!setenv(per,"5",1) && !product_root_nfqueue_lanes_from_env());
 assert(!unsetenv(per) && !setenv(total,"7",1) && !product_root_nfqueue_lanes_from_env());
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
 product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[0];
 lane->receive_allocated=PRODUCT_ROOT_RECEIVE_TOTAL;
 lane->staging=mmap(NULL,PRODUCT_ROOT_NFQUEUE_ARENA_BYTES,
   PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 assert(lane->staging!=MAP_FAILED);
 assert(product_root_nfqueue_open_lane(&product_root_nfqueue_main,&product_root_nfqueue_main.lanes[0]));
 assert(product_root_nfqueue_main.lanes[0].rcvbuf_requested==1048576 && product_root_nfqueue_main.lanes[0].rcvbuf_effective==524288);
 assert(lane->queue_flags==13);
 product_root_nfqueue_release_pool(&vm,lane);
 assert(!lane->staging && !lane->receive_allocated);
 puts("PASS actual default startup/restart:128+8 loans,16-read callbacks,1MiB request/actual readback,pre-listener failures and capped capacity visibility");
}
'''


if __name__ == "__main__":
    write_fixture(Path(sys.argv[1]),
                  prefix + base.types + base.deps + base.helpers +
                  base.graph + base.production + seams + production + main)
