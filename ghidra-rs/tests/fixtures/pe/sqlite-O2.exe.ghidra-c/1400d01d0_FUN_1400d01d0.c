
void FUN_1400d01d0(longlong param_1,longlong param_2,uint param_3,uint param_4)

{
  uint uVar1;
  longlong lVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong *plVar5;
  longlong *plVar6;
  
  uVar1 = *(uint *)(param_1 + 0x3c);
  lVar2 = *(longlong *)(param_1 + 0x40);
  plVar5 = (longlong *)(lVar2 + ((ulonglong)param_3 % (ulonglong)uVar1) * 8);
  do {
    plVar6 = plVar5;
    lVar3 = *plVar6;
    plVar5 = (longlong *)(lVar3 + 0x18);
  } while (lVar3 != param_2);
  *plVar6 = *(longlong *)(param_2 + 0x18);
  uVar4 = (ulonglong)param_4 % (ulonglong)uVar1;
  *(uint *)(param_2 + 0x10) = param_4;
  *(undefined8 *)(param_2 + 0x18) = *(undefined8 *)(lVar2 + uVar4 * 8);
  *(longlong *)(lVar2 + uVar4 * 8) = param_2;
  if (*(uint *)(param_1 + 0x2c) < param_4) {
    *(uint *)(param_1 + 0x2c) = param_4;
  }
  return;
}

