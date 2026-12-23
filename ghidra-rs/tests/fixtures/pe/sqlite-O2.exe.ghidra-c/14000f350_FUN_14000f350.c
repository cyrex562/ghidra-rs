
ulonglong FUN_14000f350(undefined8 *param_1,uint param_2,double param_3,undefined1 *param_4,
                       undefined *param_5)

{
  longlong lVar1;
  ulonglong uVar2;
  longlong lVar3;
  undefined1 *puVar4;
  code *pcVar5;
  
  uVar2 = FUN_14000f0e0(param_1,param_2,param_3,param_4);
  if ((int)uVar2 == 0) {
    lVar1 = param_1[0x11];
    lVar3 = (longlong)(int)param_2 * 0x38;
    puVar4 = &DAT_1400fd294;
    if (param_4 != (undefined1 *)0x0) {
      puVar4 = param_4;
    }
    *(undefined1 **)(lVar1 + -0x38 + lVar3) = puVar4;
    *(double *)(lVar1 + -0x28 + lVar3) = param_3;
    *(undefined2 *)(lVar1 + -0x30 + lVar3) = 0x8601;
    *(undefined1 *)(lVar1 + -0x2d + lVar3) = 0x70;
    pcVar5 = FUN_140034460;
    if (param_5 != (undefined *)0x0) {
      pcVar5 = (code *)param_5;
    }
    *(code **)(lVar1 + -8 + lVar3) = pcVar5;
  }
  else if (param_5 != (undefined *)0x0) {
    uVar2 = uVar2 & 0xffffffff;
    (*(code *)param_5)(param_3);
  }
  return uVar2;
}

