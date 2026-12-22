
void statGet(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  long lVar1;
  undefined4 uVar2;
  long lVar3;
  ulong uVar4;
  long lVar5;
  long in_FS_OFFSET;
  undefined1 local_58 [16];
  undefined4 local_48;
  int local_44;
  undefined4 local_40;
  undefined2 local_3c;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  lVar3 = sqlite3_value_blob(*param_3);
  local_58 = (undefined1  [16])0x0;
  local_48 = 0;
  local_40 = 0;
  local_44 = (*(int *)(lVar3 + 0x18) + 1) * 100;
  local_3c = 0;
  uVar2 = *(undefined4 *)(lVar3 + 0xc);
  if (*(char *)(lVar3 + 0x1c) != '\0') {
    uVar2 = *(undefined4 *)(lVar3 + 8);
  }
  sqlite3_str_appendf(local_58,&DAT_004b7873,uVar2);
  if (0 < *(int *)(lVar3 + 0x18)) {
    lVar5 = 0;
    do {
      lVar1 = lVar5 * 4;
      lVar5 = lVar5 + 1;
      uVar4 = (ulong)(*(int *)(*(long *)(lVar3 + 0x28) + lVar1) + 1);
      sqlite3_str_appendf(local_58,&DAT_004b7872,
                          ((uVar4 - 1) + (ulong)*(uint *)(lVar3 + 0xc)) / uVar4);
    } while ((int)lVar5 < *(int *)(lVar3 + 0x18));
  }
  sqlite3ResultStrAccum(param_1,local_58);
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

