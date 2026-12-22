
void sqlite3VdbeExplain(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                       undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,
                       undefined8 *param_9,char param_10,undefined8 param_11,undefined8 param_12,
                       undefined8 param_13,undefined8 param_14,undefined1 param_15)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  char in_AL;
  int iVar5;
  undefined8 uVar6;
  long lVar7;
  long in_FS_OFFSET;
  undefined4 local_d8;
  undefined4 local_d4;
  undefined1 *local_d0;
  undefined1 *local_c8;
  long local_c0;
  undefined1 local_b8 [24];
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_c0 = *(long *)(in_FS_OFFSET + 0x28);
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  if (*(char *)((long)param_9 + 0x10b) == '\x02') {
    local_d0 = &param_15;
    local_c8 = local_b8;
    local_d8 = 0x18;
    local_d4 = 0x30;
    uVar6 = sqlite3VMPrintf(*param_9,param_11,&local_d8);
    uVar1 = *(undefined4 *)(param_9 + 0x23);
    lVar3 = param_9[2];
    iVar2 = *(int *)(lVar3 + 0x98);
    if (iVar2 < *(int *)(lVar3 + 0x9c)) {
      *(int *)(lVar3 + 0x98) = iVar2 + 1;
      lVar7 = (long)iVar2;
      lVar4 = *(long *)(lVar3 + 0x90);
      *(undefined4 *)(lVar4 + 0xc + lVar7 * 0x18) = 0;
      *(undefined8 *)(lVar4 + 0x10 + lVar7 * 0x18) = 0;
      *(undefined4 *)(lVar4 + lVar7 * 0x18) = 0xb4;
      *(ulong *)(lVar4 + 4 + lVar7 * 0x18) = CONCAT44(uVar1,iVar2);
      iVar5 = iVar2;
    }
    else {
      iVar5 = growOp3(lVar3,0xb4,iVar2,uVar1,0);
    }
    sqlite3VdbeChangeP4(lVar3,iVar5,uVar6,0xfffffff9);
    if (param_10 != '\0') {
      *(int *)(param_9 + 0x23) = iVar2;
    }
  }
  if (local_c0 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

