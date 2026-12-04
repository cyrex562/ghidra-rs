
void FUN_140039020(longlong param_1)

{
  ushort *puVar1;
  ushort uVar2;
  ushort *puVar3;
  ushort *puVar4;
  
  puVar1 = (ushort *)(param_1 + -4);
  FUN_140052070((PSRWLOCK)&DAT_140072240);
  if ((ushort **)DAT_140072450 != &DAT_140072450 && DAT_140072450 != (ushort *)0x0) {
    puVar3 = (ushort *)0x0;
    puVar4 = DAT_140072450;
    do {
      uVar2 = puVar4[1];
      if (puVar4 + (ulonglong)uVar2 * 2 == puVar1) {
        puVar4[1] = *(short *)(param_1 + -2) + uVar2;
        goto LAB_1400390f1;
      }
      if (puVar1 + (ulonglong)*(ushort *)(param_1 + -2) * 2 == puVar4) {
        *(ushort *)(param_1 + -2) = *(ushort *)(param_1 + -2) + uVar2;
        if (puVar3 == (ushort *)0x0) {
          DAT_140072450 = puVar1;
          *puVar1 = *puVar4;
        }
        else {
          *puVar3 = (ushort)((int)puVar1 + 0xbff8ddb0U >> 2);
        }
        goto LAB_1400390f1;
      }
      uVar2 = *puVar4;
      puVar3 = puVar4;
      puVar4 = (ushort *)(&DAT_140072250 + (ulonglong)uVar2 * 4);
    } while (uVar2 != 0x80);
  }
  *puVar1 = (ushort)((int)DAT_140072450 + 0xbff8ddb0U >> 2);
  DAT_140072450 = puVar1;
LAB_1400390f1:
  FUN_1400520b0((PSRWLOCK)&DAT_140072240);
  return;
}

