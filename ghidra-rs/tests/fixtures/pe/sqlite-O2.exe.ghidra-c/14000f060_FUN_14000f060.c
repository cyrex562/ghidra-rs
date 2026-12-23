
ulonglong FUN_14000f060(undefined8 *param_1,uint param_2,double param_3,undefined8 param_4)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  longlong lVar4;
  double in_R8;
  
  uVar3 = FUN_14000f0e0(param_1,param_2,in_R8,param_4);
  if ((int)uVar3 == 0) {
    lVar2 = param_1[0x11];
    lVar4 = (longlong)(int)param_2 * 0x38;
    lVar1 = lVar2 + lVar4;
    if ((*(byte *)(lVar2 + -0x2f + lVar4) & 0x24) == 0) {
      *(undefined2 *)(lVar1 + -0x30) = 1;
    }
    else {
      uVar3 = uVar3 & 0xffffffff;
      FUN_140032c20((longlong *)(lVar2 + lVar4 + -0x38));
    }
    if (!NAN(param_3)) {
      *(double *)(lVar1 + -0x38) = param_3;
      *(undefined2 *)(lVar1 + -0x30) = 8;
    }
  }
  return uVar3;
}

