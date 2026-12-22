
undefined8 memdbRead(long param_1,void *param_2,int param_3,long param_4)

{
  long *plVar1;
  void *__dest;
  size_t __n;
  
  __n = (size_t)param_3;
  plVar1 = *(long **)(param_1 + 8);
  if ((long)(__n + param_4) <= *plVar1) {
    memcpy(param_2,(void *)(plVar1[3] + param_4),__n);
    return 0;
  }
  __dest = memset(param_2,0,__n);
  if (param_4 < *plVar1) {
    memcpy(__dest,(void *)(param_4 + plVar1[3]),*plVar1 - param_4);
  }
  return 0x20a;
}

