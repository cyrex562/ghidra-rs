
void FUN_1400bf8d0(longlong *param_1,undefined8 *param_2)

{
  byte bVar1;
  uint uVar2;
  undefined **ppuVar3;
  longlong lVar4;
  
  bVar1 = *(byte *)((longlong)param_2 + 0xb);
  uVar2 = 1;
  if (1 < bVar1) {
    uVar2 = (uint)bVar1;
  }
  FUN_140053ac0(param_1,uVar2);
  if ((ulonglong)bVar1 == 0) {
    if (*(char *)(*param_1 + 99) == '\0') {
      FUN_14000d980((longlong *)param_1[0x14],(undefined8 *)*param_2,-1,'\x01',(undefined *)0x0);
    }
  }
  else {
    ppuVar3 = &PTR_DAT_140100f00 + *(byte *)((longlong)param_2 + 10);
    lVar4 = 0;
    do {
      if (*(char *)(*param_1 + 99) == '\0') {
        FUN_14000d980((longlong *)(param_1[0x14] + lVar4),(undefined8 *)*ppuVar3,-1,'\x01',
                      (undefined *)0x0);
      }
      lVar4 = lVar4 + 0x38;
      ppuVar3 = ppuVar3 + 1;
    } while ((ulonglong)bVar1 * 0x38 != lVar4);
  }
  return;
}

