
void FUN_1400029b0(longlong param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  longlong lVar1;
  undefined8 uVar2;
  longlong lVar3;
  
  uVar2 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  if (param_1 != 0 && (int)uVar2 == 0) {
    if (DAT_14011e840 == param_1) {
      DAT_14011e840 = *(longlong *)(param_1 + 0x10);
    }
    else {
      lVar1 = DAT_14011e840;
      if (DAT_14011e840 != 0) {
        do {
          lVar3 = lVar1;
          lVar1 = *(longlong *)(lVar3 + 0x10);
          if (lVar1 == 0) break;
        } while (lVar1 != param_1);
        if (lVar1 == param_1) {
          *(undefined8 *)(lVar3 + 0x10) = *(undefined8 *)(param_1 + 0x10);
        }
      }
    }
  }
  return;
}

