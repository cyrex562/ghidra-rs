
ulong vdbeCompareMemString(undefined8 *param_1,undefined8 *param_2,long param_3,undefined1 *param_4)

{
  undefined4 uVar1;
  undefined4 uVar2;
  ulong uVar3;
  long lVar4;
  long lVar5;
  char cVar6;
  undefined8 local_b0;
  undefined8 uStack_a8;
  long local_a0;
  int local_90;
  undefined8 local_88;
  undefined8 local_70;
  undefined8 uStack_68;
  long local_60;
  int local_50;
  undefined8 local_48;
  
  cVar6 = *(char *)(param_3 + 8);
  if (*(char *)((long)param_1 + 10) == cVar6) {
                    /* WARNING: Could not recover jumptable at 0x010734a0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    uVar3 = (**(code **)(param_3 + 0x18))
                      (*(undefined8 *)(param_3 + 0x10),*(undefined4 *)((long)param_1 + 0xc),
                       param_1[2],*(undefined4 *)((long)param_2 + 0xc),param_2[2]);
    return uVar3;
  }
  local_88 = param_1[5];
  uStack_68 = param_1[1];
  local_70 = *param_1;
  local_50 = 0;
  local_60 = param_1[2];
  local_90 = 0;
  if ((*(byte *)((long)param_1 + 9) >> 3 & 1) == 0) {
    uStack_68 = uStack_68 & 0xffffffffffffe3ff | 0x1000;
  }
  uStack_a8 = param_2[1];
  local_b0 = *param_2;
  local_a0 = param_2[2];
  if ((*(byte *)((long)param_2 + 9) >> 3 & 1) == 0) {
    uStack_a8 = uStack_a8 & 0xffffffffffffe3ff | 0x1000;
  }
  local_48 = local_88;
  if (((((ushort)uStack_68 ^ 0xffff) & 0x202) == 0) && (uStack_68._2_1_ == cVar6)) {
    lVar4 = local_60;
  }
  else if ((uStack_68 & 1) == 0) {
    lVar4 = valueToText(&local_70,cVar6);
    cVar6 = *(char *)(param_3 + 8);
  }
  else {
    lVar4 = 0;
  }
  if (((((ushort)uStack_a8 ^ 0xffff) & 0x202) == 0) &&
     (lVar5 = local_a0, uVar3 = uStack_a8, uStack_a8._2_1_ == cVar6)) {
joined_r0x010735bc:
    uStack_a8 = uVar3;
    if ((lVar4 != 0) && (lVar5 != 0)) {
      uStack_68._4_4_ = (undefined4)(uStack_68 >> 0x20);
      uVar2 = uStack_68._4_4_;
      uStack_a8._4_4_ = (undefined4)(uVar3 >> 0x20);
      uVar1 = uStack_a8._4_4_;
      uVar3 = (**(code **)(param_3 + 0x18))(*(undefined8 *)(param_3 + 0x10),uVar2,lVar4,uVar1);
      uVar3 = uVar3 & 0xffffffff;
      goto LAB_010735f0;
    }
  }
  else if ((uStack_a8 & 1) == 0) {
    lVar5 = valueToText(&local_b0,cVar6);
    uVar3 = uStack_a8;
    goto joined_r0x010735bc;
  }
  uVar3 = 0;
  if (param_4 != (undefined1 *)0x0) {
    *param_4 = 7;
  }
LAB_010735f0:
  if ((uStack_68 & 0x2400) != 0 || local_50 != 0) {
    vdbeMemClear(&local_70);
  }
  if ((uStack_a8 & 0x2400) != 0 || local_90 != 0) {
    vdbeMemClear(&local_b0);
  }
  return uVar3;
}

