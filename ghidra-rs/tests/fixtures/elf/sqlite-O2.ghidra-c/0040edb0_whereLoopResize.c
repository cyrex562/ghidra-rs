
undefined8 whereLoopResize(undefined8 param_1,long param_2,int param_3)

{
  void *__dest;
  undefined8 uVar1;
  uint uVar2;
  
  if (param_3 <= (int)(uint)*(ushort *)(param_2 + 0x30)) {
    return 0;
  }
  uVar2 = param_3 + 7U & 0xfffffff8;
  __dest = (void *)sqlite3DbMallocRawNN(param_1,(long)(int)uVar2 << 3);
  if (__dest == (void *)0x0) {
    uVar1 = 7;
  }
  else {
    memcpy(__dest,*(void **)(param_2 + 0x38),(ulong)*(ushort *)(param_2 + 0x30) << 3);
    if (*(long *)(param_2 + 0x38) != param_2 + 0x48) {
      sqlite3DbFreeNN(param_1);
    }
    *(void **)(param_2 + 0x38) = __dest;
    uVar1 = 0;
    *(short *)(param_2 + 0x30) = (short)uVar2;
  }
  return uVar1;
}

