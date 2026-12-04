
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ushort * FUN_140038e70(longlong param_1)

{
  ushort uVar1;
  ulonglong uVar2;
  ushort *puVar3;
  ulonglong uVar4;
  ushort *puVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  
  FUN_140052070((PSRWLOCK)&DAT_140072240);
  if (DAT_140072450 == (ushort *)0x0) {
    DAT_140072450 = (ushort *)&DAT_14007225c;
    _DAT_14007225c = 0x7d0080;
  }
  else if ((ushort **)DAT_140072450 == &DAT_140072450) goto LAB_140038f1a;
  uVar4 = param_1 + 3U >> 2;
  uVar2 = uVar4 + 1;
  puVar5 = (ushort *)0x0;
  puVar3 = DAT_140072450;
  do {
    uVar1 = puVar3[1];
    uVar7 = (ulonglong)uVar1;
    uVar8 = (ulonglong)((uint)uVar1 - (int)uVar2 & 3);
    if (uVar7 <= uVar2) {
      uVar8 = 0;
    }
    uVar8 = uVar8 + uVar2;
    if (uVar8 < uVar7) {
      uVar6 = (uint)uVar1 - (int)uVar8;
      puVar3[1] = (ushort)uVar6;
      uVar2 = (ulonglong)(uVar6 & 0xffff);
      puVar3[uVar2 * 2] = 0;
      puVar3[uVar2 * 2 + 1] = (ushort)uVar8;
      puVar3 = puVar3 + uVar2 * 2 + 2;
      goto LAB_140038f65;
    }
    if (uVar4 < uVar7) {
      if (puVar5 == (ushort *)0x0) {
        DAT_140072450 = (ushort *)(&DAT_140072250 + (ulonglong)*puVar3 * 4);
      }
      else {
        *puVar5 = *puVar3;
      }
      *puVar3 = 0;
      puVar3 = puVar3 + 2;
      goto LAB_140038f65;
    }
    uVar1 = *puVar3;
    puVar5 = puVar3;
    puVar3 = (ushort *)(&DAT_140072250 + (ulonglong)uVar1 * 4);
  } while (uVar1 != 0x80);
LAB_140038f1a:
  puVar3 = (ushort *)0x0;
LAB_140038f65:
  FUN_1400520b0((PSRWLOCK)&DAT_140072240);
  return puVar3;
}

