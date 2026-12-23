
ulonglong FUN_14000f280(undefined8 *param_1,uint param_2,double param_3,undefined8 param_4)

{
  longlong lVar1;
  ulonglong uVar2;
  longlong lVar3;
  
  uVar2 = FUN_14000f0e0(param_1,param_2,param_3,param_4);
  if ((int)uVar2 == 0) {
    lVar1 = param_1[0x11];
    lVar3 = (longlong)(int)param_2 * 0x38;
    if ((*(byte *)(lVar1 + -0x2f + lVar3) & 0x24) == 0) {
      *(longlong *)(lVar1 + lVar3 + -0x38) = (longlong)SUB84(param_3,0);
      *(undefined2 *)(lVar1 + lVar3 + -0x30) = 4;
    }
    else {
      uVar2 = uVar2 & 0xffffffff;
      FUN_140034420((longlong *)(lVar1 + lVar3 + -0x38),(longlong)SUB84(param_3,0));
    }
  }
  return uVar2;
}

