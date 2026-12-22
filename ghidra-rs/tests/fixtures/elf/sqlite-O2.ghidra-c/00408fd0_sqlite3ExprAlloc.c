
undefined1 * sqlite3ExprAlloc(undefined8 param_1,int param_2,long *param_3,int param_4)

{
  int iVar1;
  uint uVar2;
  undefined1 *puVar3;
  undefined1 *__dest;
  ulong __n;
  long in_FS_OFFSET;
  int local_34;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_34 = 0;
  if (param_3 == (long *)0x0) {
    puVar3 = (undefined1 *)sqlite3DbMallocRawNN(param_1,0x48);
    if (puVar3 == (undefined1 *)0x0) {
LAB_0040902f:
      puVar3 = (undefined1 *)0x0;
      goto LAB_00409031;
    }
    *puVar3 = (char)param_2;
    *(undefined1 (*) [16])(puVar3 + 0x31) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(puVar3 + 1) = (undefined1  [16])0x0;
    *(undefined8 *)(puVar3 + 0x40) = 0;
    *(undefined2 *)(puVar3 + 0x32) = 0xffff;
    *(undefined1 (*) [16])(puVar3 + 0x11) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(puVar3 + 0x21) = (undefined1  [16])0x0;
  }
  else {
    if ((param_2 == 0x9a) && (*param_3 != 0)) {
      iVar1 = sqlite3GetInt32(*param_3,&local_34);
      if (iVar1 == 0) goto LAB_00409010;
      puVar3 = (undefined1 *)sqlite3DbMallocRawNN(param_1,0x48);
      if (puVar3 == (undefined1 *)0x0) goto LAB_0040902f;
      *puVar3 = 0x9a;
      *(undefined1 (*) [16])(puVar3 + 0x31) = (undefined1  [16])0x0;
      *(undefined8 *)(puVar3 + 0x40) = 0;
      *(undefined2 *)(puVar3 + 0x32) = 0xffff;
      *(undefined1 (*) [16])(puVar3 + 1) = (undefined1  [16])0x0;
      *(undefined1 (*) [16])(puVar3 + 0x11) = (undefined1  [16])0x0;
      *(undefined1 (*) [16])(puVar3 + 0x21) = (undefined1  [16])0x0;
    }
    else {
LAB_00409010:
      iVar1 = (int)param_3[1] + 1;
      puVar3 = (undefined1 *)sqlite3DbMallocRawNN(param_1,(long)iVar1 + 0x48);
      if (puVar3 == (undefined1 *)0x0) goto LAB_0040902f;
      *puVar3 = (char)param_2;
      *(undefined1 (*) [16])(puVar3 + 0x31) = (undefined1  [16])0x0;
      *(undefined1 (*) [16])(puVar3 + 1) = (undefined1  [16])0x0;
      *(undefined8 *)(puVar3 + 0x40) = 0;
      *(undefined2 *)(puVar3 + 0x32) = 0xffff;
      *(undefined1 (*) [16])(puVar3 + 0x11) = (undefined1  [16])0x0;
      *(undefined1 (*) [16])(puVar3 + 0x21) = (undefined1  [16])0x0;
      if (iVar1 != 0) {
        uVar2 = *(uint *)(param_3 + 1);
        __n = (ulong)uVar2;
        __dest = puVar3 + 0x48;
        *(undefined1 **)(puVar3 + 8) = __dest;
        if (uVar2 != 0) {
          __dest = memcpy(__dest,(void *)*param_3,__n);
          __n = (ulong)*(uint *)(param_3 + 1);
        }
        __dest[__n] = 0;
        if (param_4 != 0) {
          if ((char)sqlite3CtypeMap[**(byte **)(puVar3 + 8)] < '\0') {
            uVar2 = 0x4000000;
            if (**(byte **)(puVar3 + 8) == 0x22) {
              uVar2 = 0x4000040;
            }
            *(uint *)(puVar3 + 4) = *(uint *)(puVar3 + 4) | uVar2;
            sqlite3Dequote();
          }
        }
        goto LAB_004090c0;
      }
    }
    *(int *)(puVar3 + 8) = local_34;
    *(uint *)(puVar3 + 4) = (-(uint)(local_34 == 0) & 0x10000000) + 0x10800400;
  }
LAB_004090c0:
  *(undefined4 *)(puVar3 + 0x28) = 1;
LAB_00409031:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return puVar3;
}

