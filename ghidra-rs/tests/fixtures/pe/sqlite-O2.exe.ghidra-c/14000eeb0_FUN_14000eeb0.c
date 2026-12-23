
ulonglong FUN_14000eeb0(longlong *param_1,uint param_2,undefined8 *param_3,longlong param_4,
                       undefined *param_5,char param_6)

{
  uint uVar1;
  ulonglong uVar2;
  longlong *plVar3;
  undefined8 uVar4;
  undefined4 extraout_var;
  longlong lVar5;
  
  uVar2 = FUN_14000f0e0(param_1,param_2,(double)param_3,param_4);
  if ((int)uVar2 != 0) {
    if (param_5 + -1 < (undefined *)0xfffffffffffffffe) {
      (*(code *)param_5)(param_3);
      return uVar2 & 0xffffffff;
    }
    return uVar2;
  }
  if (param_3 == (undefined8 *)0x0) {
    return 0;
  }
  lVar5 = param_1[0x11];
  plVar3 = (longlong *)(lVar5 + (longlong)(int)param_2 * 0x38 + -0x38);
  uVar4 = FUN_14000d980(plVar3,param_3,param_4,param_6,param_5);
  uVar1 = (uint)uVar4;
  if ((param_6 != '\0') && (uVar1 == 0)) {
    lVar5 = lVar5 + (longlong)(int)param_2 * 0x38;
    if ((*(byte *)(lVar5 + -0x30) & 2) == 0) {
      return 0;
    }
    if (*(char *)(*param_1 + 0x60) == *(char *)(lVar5 + -0x2e)) {
      return 0;
    }
    uVar4 = FUN_140033500(plVar3,*(char *)(*param_1 + 0x60));
    uVar1 = (uint)uVar4;
  }
  if (uVar1 == 0) {
    return 0;
  }
  plVar3 = (longlong *)*param_1;
  *(uint *)(plVar3 + 10) = uVar1;
  FUN_140020a40(plVar3,uVar1);
  uVar1 = FUN_1400303b0((longlong *)*param_1,uVar1);
  return CONCAT44(extraout_var,uVar1);
}

