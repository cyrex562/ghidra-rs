
undefined1 *
sqlite3SelectNew(long *param_1,long param_2,long param_3,undefined8 param_4,undefined8 param_5,
                undefined8 param_6,undefined8 param_7,undefined4 param_8,undefined8 param_9)

{
  long lVar1;
  int iVar2;
  undefined1 *puVar3;
  undefined8 uVar4;
  undefined1 *puVar5;
  long in_FS_OFFSET;
  undefined8 local_d8;
  undefined4 local_d0;
  undefined1 local_c8 [136];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  puVar3 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,0x80);
  puVar5 = local_c8;
  if (puVar3 != (undefined1 *)0x0) {
    puVar5 = puVar3;
  }
  if (param_2 == 0) {
    local_d8 = 0;
    local_d0 = 0;
    uVar4 = sqlite3ExprAlloc(*param_1,0xb3,&local_d8,0);
    param_2 = sqlite3ExprListAppendNew(*param_1,uVar4);
  }
  *puVar5 = 0x89;
  *(undefined8 *)(puVar5 + 8) = 0;
  *(undefined4 *)(puVar5 + 4) = param_8;
  iVar2 = *(int *)((long)param_1 + 0x84);
  *(long *)(puVar5 + 0x20) = param_2;
  iVar2 = iVar2 + 1;
  *(int *)((long)param_1 + 0x84) = iVar2;
  *(int *)(puVar5 + 0x10) = iVar2;
  *(undefined8 *)(puVar5 + 0x14) = 0xffffffffffffffff;
  *(undefined2 *)(puVar5 + 2) = 0;
  if (param_3 == 0) {
    param_3 = sqlite3DbMallocZero(*param_1,0x78);
  }
  lVar1 = *param_1;
  *(long *)(puVar5 + 0x28) = param_3;
  *(undefined8 *)(puVar5 + 0x30) = param_4;
  *(undefined8 *)(puVar5 + 0x38) = param_5;
  *(undefined8 *)(puVar5 + 0x48) = param_7;
  *(undefined8 *)(puVar5 + 0x40) = param_6;
  *(undefined8 *)(puVar5 + 0x50) = 0;
  *(undefined8 *)(puVar5 + 0x58) = 0;
  *(undefined8 *)(puVar5 + 0x60) = param_9;
  *(undefined8 *)(puVar5 + 0x68) = 0;
  *(undefined8 *)(puVar5 + 0x70) = 0;
  *(undefined8 *)(puVar5 + 0x78) = 0;
  if (*(char *)(lVar1 + 99) != '\0') {
    clearSelect(lVar1,puVar5,puVar5 != local_c8);
    puVar3 = (undefined1 *)0x0;
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return puVar3;
}

