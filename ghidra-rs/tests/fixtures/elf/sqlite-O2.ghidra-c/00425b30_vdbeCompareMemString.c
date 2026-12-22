
ulong vdbeCompareMemString(undefined8 *param_1,long param_2,long param_3,undefined1 *param_4)

{
  uint uVar1;
  ulong uVar2;
  long lVar3;
  char cVar4;
  long in_FS_OFFSET;
  undefined8 local_98;
  undefined8 uStack_90;
  long local_88;
  int local_78;
  undefined8 local_70;
  undefined1 local_58 [8];
  ushort local_50;
  char local_4e;
  undefined4 local_4c;
  long local_48;
  int local_38;
  undefined8 local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(char *)((long)param_1 + 10) == *(char *)(param_3 + 8)) {
    if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Could not recover jumptable at 0x00425b94. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar2 = (**(code **)(param_3 + 0x18))
                        (*(undefined8 *)(param_3 + 0x10),*(undefined4 *)((long)param_1 + 0xc),
                         param_1[2],*(undefined4 *)(param_2 + 0xc),*(undefined8 *)(param_2 + 0x10));
      return uVar2;
    }
    goto LAB_00425d1d;
  }
  local_70 = param_1[5];
  local_98 = *param_1;
  uStack_90 = param_1[1];
  local_78 = 0;
  local_88 = param_1[2];
  local_50 = 1;
  local_38 = 0;
  if ((*(ushort *)(param_1 + 1) & 0x800) == 0) {
    uStack_90._2_6_ = (undefined6)(uStack_90 >> 0x10);
    uStack_90 = CONCAT62(uStack_90._2_6_,*(ushort *)(param_1 + 1)) & 0xffffffffffffe3ff | 0x1000;
  }
  local_30 = local_70;
  sqlite3VdbeMemShallowCopy(local_58,param_2,0x1000);
  cVar4 = *(char *)(param_3 + 8);
  if ((((~(ushort)uStack_90 & 0x202) != 0) || (lVar3 = local_88, cVar4 != uStack_90._2_1_)) &&
     (lVar3 = 0, (uStack_90 & 1) == 0)) {
    lVar3 = valueToText(&local_98);
    cVar4 = *(char *)(param_3 + 8);
  }
  if (((~local_50 & 0x202) == 0) && (cVar4 == local_4e)) {
LAB_00425c63:
    if ((lVar3 == 0) || (local_48 == 0)) goto LAB_00425ce0;
    uVar1 = (**(code **)(param_3 + 0x18))
                      (*(undefined8 *)(param_3 + 0x10),uStack_90._4_4_,lVar3,local_4c);
    uVar2 = (ulong)uVar1;
  }
  else {
    if ((local_50 & 1) == 0) {
      local_48 = valueToText(local_58);
      goto LAB_00425c63;
    }
LAB_00425ce0:
    if (param_4 != (undefined1 *)0x0) {
      *param_4 = 7;
    }
    uVar2 = 0;
  }
  if (((uStack_90 & 0x2400) != 0) || (local_78 != 0)) {
    vdbeMemClear(&local_98);
  }
  if (((local_50 & 0x2400) != 0) || (local_38 != 0)) {
    vdbeMemClear(local_58);
  }
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar2;
  }
LAB_00425d1d:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

