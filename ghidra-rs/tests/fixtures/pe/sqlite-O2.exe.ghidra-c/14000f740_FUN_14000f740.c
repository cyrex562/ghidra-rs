
uint FUN_14000f740(longlong *param_1,uint param_2,double param_3,undefined8 param_4)

{
  longlong lVar1;
  longlong lVar2;
  uint uVar3;
  undefined8 uVar4;
  longlong lVar5;
  longlong *plVar6;
  int iVar7;
  
  plVar6 = (longlong *)*param_1;
  uVar3 = 0x12;
  if ((ulonglong)param_3 <= (ulonglong)(longlong)(int)plVar6[0x11]) {
    uVar4 = FUN_14000f0e0(param_1,param_2,param_3,param_4);
    uVar3 = (uint)uVar4;
    if (uVar3 == 0) {
      lVar2 = param_1[0x11];
      lVar5 = (longlong)(int)param_2 * 0x38;
      lVar1 = lVar2 + lVar5;
      if (((*(byte *)(lVar2 + -0x2f + lVar5) & 0x24) != 0) || (*(int *)(lVar1 + -0x18) != 0)) {
        FUN_140032b50((longlong *)(lVar5 + lVar2 + -0x38));
      }
      *(undefined2 *)(lVar1 + -0x30) = 0x4010;
      *(undefined4 *)(lVar1 + -0x2c) = 0;
      uVar3 = 0;
      iVar7 = SUB84(param_3,0);
      if (iVar7 < 1) {
        iVar7 = 0;
      }
      *(int *)(lVar1 + -0x38) = iVar7;
      *(undefined1 *)(lVar1 + -0x2e) = 1;
      *(undefined8 *)(lVar1 + -0x28) = 0;
      plVar6 = (longlong *)*param_1;
      if (*(char *)((longlong)plVar6 + 99) == '\0') {
        return 0;
      }
    }
    else {
      plVar6 = (longlong *)*param_1;
    }
  }
  uVar3 = FUN_1400303b0(plVar6,uVar3);
  return uVar3;
}

