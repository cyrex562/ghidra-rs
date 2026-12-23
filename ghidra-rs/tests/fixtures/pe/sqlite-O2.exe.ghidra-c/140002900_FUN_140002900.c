
void FUN_140002900(longlong param_1,int param_2)

{
  longlong lVar1;
  undefined8 uVar2;
  longlong lVar3;
  undefined4 in_register_00000014;
  longlong *in_R8;
  longlong lVar4;
  longlong in_R9;
  
  uVar2 = FUN_1400020d0(param_1,CONCAT44(in_register_00000014,param_2),in_R8,in_R9);
  lVar3 = DAT_14011e840;
  if ((int)uVar2 != 0) {
    return;
  }
  if (param_1 != 0) {
    if (DAT_14011e840 == param_1) {
      lVar3 = *(longlong *)(param_1 + 0x10);
      DAT_14011e840 = lVar3;
    }
    else {
      if (DAT_14011e840 == 0) {
        lVar3 = 0;
        goto LAB_140002990;
      }
      lVar1 = DAT_14011e840;
      do {
        lVar4 = lVar1;
        lVar1 = *(longlong *)(lVar4 + 0x10);
        if (lVar1 == 0) break;
      } while (lVar1 != param_1);
      if (lVar1 == param_1) {
        *(undefined8 *)(lVar4 + 0x10) = *(undefined8 *)(param_1 + 0x10);
      }
    }
  }
  if (lVar3 != 0 && param_2 == 0) {
    *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(lVar3 + 0x10);
    *(longlong *)(lVar3 + 0x10) = param_1;
    return;
  }
LAB_140002990:
  *(longlong *)(param_1 + 0x10) = lVar3;
  DAT_14011e840 = param_1;
  return;
}

