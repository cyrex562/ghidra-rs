
void FUN_1400365d0(longlong param_1)

{
  ushort *puVar1;
  ushort uVar2;
  ushort *puVar3;
  ushort *puVar4;
  
  puVar1 = (ushort *)(param_1 + -4);
  FUN_14004f620((PSRWLOCK)&DAT_14006f240);
  if ((ushort **)DAT_14006f450 != &DAT_14006f450 && DAT_14006f450 != (ushort *)0x0) {
    puVar3 = (ushort *)0x0;
    puVar4 = DAT_14006f450;
    do {
      uVar2 = puVar4[1];
      if (puVar4 + (ulonglong)uVar2 * 2 == puVar1) {
        puVar4[1] = *(short *)(param_1 + -2) + uVar2;
        goto LAB_1400366a1;
      }
      if (puVar1 + (ulonglong)*(ushort *)(param_1 + -2) * 2 == puVar4) {
        *(ushort *)(param_1 + -2) = *(ushort *)(param_1 + -2) + uVar2;
        if (puVar3 == (ushort *)0x0) {
          DAT_14006f450 = puVar1;
          *puVar1 = *puVar4;
        }
        else {
          *puVar3 = (ushort)((int)puVar1 + 0xbff90db0U >> 2);
        }
        goto LAB_1400366a1;
      }
      uVar2 = *puVar4;
      puVar3 = puVar4;
      puVar4 = (ushort *)(&DAT_14006f250 + (ulonglong)uVar2 * 4);
    } while (uVar2 != 0x80);
  }
  *puVar1 = (ushort)((int)DAT_14006f450 + 0xbff90db0U >> 2);
  DAT_14006f450 = puVar1;
LAB_1400366a1:
  FUN_14004f660((PSRWLOCK)&DAT_14006f240);
  return;
}

