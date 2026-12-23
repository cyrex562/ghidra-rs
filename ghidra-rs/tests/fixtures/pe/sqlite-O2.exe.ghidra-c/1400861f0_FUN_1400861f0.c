
ulonglong FUN_1400861f0(longlong *param_1,double param_2,longlong *param_3,int param_4)

{
  longlong lVar1;
  double dVar2;
  ulonglong uVar3;
  longlong *plVar4;
  undefined4 uVar5;
  longlong *plVar6;
  
  lVar1 = *param_1;
  uVar3 = 0;
  if (*(char *)(lVar1 + 0xc5) == '\0') {
    dVar2 = *(double *)(*(longlong *)(lVar1 + 0x20) + (longlong)param_4 * 0x20);
    plVar6 = param_3;
    uVar3 = (**(code **)(lVar1 + 0x1f8))
                      (*(undefined8 *)(lVar1 + 0x200),0x14,param_2,param_3,dVar2,param_1[0x2a]);
    if ((int)uVar3 == 1) {
      plVar4 = FUN_140005e30((undefined1 (*) [16])"%s.%s",param_2,param_3,(longlong)plVar6);
      if ((param_4 != 0) || (2 < *(int *)(lVar1 + 0x28))) {
        FUN_140005e30((undefined1 (*) [16])"%s.%z",dVar2,plVar4,(longlong)plVar6);
      }
      FUN_1400117e0(param_1);
      uVar3 = 1;
      uVar5 = 0x17;
    }
    else {
      if ((uVar3 & 0xfffffffd) == 0) {
        return uVar3;
      }
      uVar3 = uVar3 & 0xffffffff;
      FUN_1400117e0(param_1);
      uVar5 = 1;
    }
    *(undefined4 *)(param_1 + 3) = uVar5;
  }
  return uVar3;
}

