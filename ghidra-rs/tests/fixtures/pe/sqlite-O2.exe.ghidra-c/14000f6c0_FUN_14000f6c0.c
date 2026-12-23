
ulonglong FUN_14000f6c0(undefined8 *param_1,uint param_2,double param_3,undefined8 param_4)

{
  longlong lVar1;
  longlong lVar2;
  ulonglong uVar3;
  int iVar4;
  longlong lVar5;
  
  uVar3 = FUN_14000f0e0(param_1,param_2,param_3,param_4);
  if ((int)uVar3 == 0) {
    lVar2 = param_1[0x11];
    lVar5 = (longlong)(int)param_2 * 0x38;
    lVar1 = lVar2 + lVar5;
    if (((*(byte *)(lVar2 + -0x2f + lVar5) & 0x24) != 0) || (*(int *)(lVar1 + -0x18) != 0)) {
      uVar3 = uVar3 & 0xffffffff;
      FUN_140032b50((longlong *)(lVar2 + lVar5 + -0x38));
    }
    *(undefined2 *)(lVar1 + -0x30) = 0x4010;
    iVar4 = 0;
    if (0 < SUB84(param_3,0)) {
      iVar4 = SUB84(param_3,0);
    }
    *(undefined4 *)(lVar1 + -0x2c) = 0;
    *(int *)(lVar1 + -0x38) = iVar4;
    *(undefined1 *)(lVar1 + -0x2e) = 1;
    *(undefined8 *)(lVar1 + -0x28) = 0;
  }
  return uVar3;
}

