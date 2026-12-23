/* Synthetic envelopes against the real typed predicate; no device or keys. */
#define main inherited_application_repeat_main
#include "test_application_repeat.c"
#undef main

static void query(management_command_t *c,commission_t *s,unsigned ctx,uint32_t fc){
 request(c,s,ctx,fc);c->kind=M_QUERY;c->mac_length=47;permit_hash(c->mac,c->mac_length,c->hash);
}

int main(void){
 commission_t pair[2];management_command_t c;uint8_t out[68];size_t n;
 for(unsigned ctx=0;ctx<2;ctx++){
  setup(&pair[0],0);setup(&pair[1],1);commission_t peer=pair[1-ctx];
  query(&c,&pair[ctx],ctx,96);
  check(management_tx(&pair[ctx],&c,70000000u,out,&n)==NULL,"query accepted without TYPE07 baseline");
  check(n==47&&!memcmp(out,c.mac,47),"query exact 47 bytes, no padding");
  check(!memcmp(&pair[1-ctx],&peer,sizeof(peer)),"query does not alter other context");
  check(management_tx(&pair[ctx],&c,70000000u,out,&n)!=NULL,"pending query not replayed");
  management_done(&pair[ctx],true,false,M_QUERY,70000100u);
  check(management_tx(&pair[ctx],&c,70000100u,out,&n)!=NULL,"completed query FC never reused");
  request(&c,&pair[ctx],ctx,128);
  check(management_tx(&pair[ctx],&c,70000100u,out,&n)==NULL&&n==68,"setter uses next fresh block after query");
  management_done(&pair[ctx],true,false,M_APP,70000200u);
  query(&c,&pair[ctx],ctx,160);c.mac_length=68;permit_hash(c.mac,68,c.hash);
  check(management_tx(&pair[ctx],&c,70000200u,out,&n)!=NULL,"query cannot carry setter-size payload");
  query(&c,&pair[ctx],ctx,160);c.kind=M_APP;
  check(management_tx(&pair[ctx],&c,70000200u,out,&n)!=NULL,"setter cannot carry query-size payload");
  const unsigned offsets[]={0,3,5,7,9,11,13,15,17,18,22,30};
  for(unsigned k=0;k<sizeof(offsets)/sizeof(offsets[0]);k++){
   query(&c,&pair[ctx],ctx,160);c.mac[offsets[k]]^=1;permit_hash(c.mac,47,c.hash);
   check(management_tx(&pair[ctx],&c,70000200u,out,&n)!=NULL,"wrong query context/envelope/counter refused");
  }
  query(&c,&pair[ctx],ctx,160);c.hash[0]^=1;
  check(management_tx(&pair[ctx],&c,70000200u,out,&n)!=NULL,"wrong query digest refused");
  query(&c,&pair[ctx],ctx,160);c.guard[0]='3';
  check(management_tx(&pair[ctx],&c,70000200u,out,&n)!=NULL,"wrong query guard refused");
  query(&c,&pair[ctx],ctx,160);c.generation++;
  check(management_tx(&pair[ctx],&c,70000200u,out,&n)!=NULL,"stale query generation refused");
  query(&c,&pair[ctx],ctx,160);
  check(management_tx(&pair[ctx],&c,73000000u,out,&n)!=NULL,"query respects parent-poll readiness");
  check(management_tx(&pair[ctx],&c,70000200u,out,&n)==NULL,"new query still accepted after refusals");
  management_done(&pair[ctx],false,true,M_QUERY,70000300u);
  check(pair[ctx].phase==G_MANAGEMENT&&pair[ctx].recovery.phase==R_ACTIVE,"clean query miss preserves active parent");
 }
 printf("status_request: %d checks, %d failures\n",checks,failures);return failures!=0;
}
