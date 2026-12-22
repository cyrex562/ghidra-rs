
undefined1 * tokenExpr(undefined8 *param_1,undefined1 param_2,void *param_3,ulong param_4)

{
  long lVar1;
  uint uVar2;
  undefined1 *puVar3;
  long *plVar4;
  ulong __n;
  
  __n = param_4 & 0xffffffff;
  puVar3 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,__n + 0x49);
  if (puVar3 != (undefined1 *)0x0) {
    *puVar3 = param_2;
    *(undefined4 *)(puVar3 + 4) = 0x800000;
    *(undefined8 *)(puVar3 + 0x38) = 0;
    *(undefined8 *)(puVar3 + 0x20) = 0;
    *(undefined8 *)(puVar3 + 0x40) = 0;
    *(undefined1 (*) [16])(puVar3 + 0x10) = (undefined1  [16])0x0;
    *(undefined2 *)(puVar3 + 1) = 0;
    *(undefined1 **)(puVar3 + 8) = puVar3 + 0x48;
    *(undefined8 *)(puVar3 + 0x2c) = 0xffff000000000000;
    memcpy(puVar3 + 0x48,param_3,__n);
    puVar3[__n + 0x48] = 0;
    if ((char)sqlite3CtypeMap[**(byte **)(puVar3 + 8)] < '\0') {
      uVar2 = 0x4000000;
      if (**(byte **)(puVar3 + 8) == 0x22) {
        uVar2 = 0x4000040;
      }
      *(uint *)(puVar3 + 4) = *(uint *)(puVar3 + 4) | uVar2;
      sqlite3Dequote();
    }
    *(undefined4 *)(puVar3 + 0x28) = 1;
    if ((1 < *(byte *)((long)param_1 + 0x10c)) && (*(byte *)((long)param_1 + 0x10c) != 3)) {
      plVar4 = (long *)sqlite3DbMallocZero(*param_1,0x20);
      if (plVar4 != (long *)0x0) {
        lVar1 = param_1[0x31];
        *plVar4 = (long)puVar3;
        plVar4[1] = (long)param_3;
        plVar4[2] = param_4;
        plVar4[3] = lVar1;
        param_1[0x31] = plVar4;
      }
    }
  }
  return puVar3;
}

