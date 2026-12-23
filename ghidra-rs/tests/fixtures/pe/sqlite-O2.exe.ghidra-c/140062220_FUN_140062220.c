
void FUN_140062220(longlong *param_1,int *param_2,undefined8 *param_3,int param_4)

{
  int iVar1;
  undefined8 uVar2;
  byte bVar3;
  byte *pbVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  int iVar7;
  byte bVar8;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  iVar1 = *param_2;
  puVar5 = (undefined8 *)*param_3;
  if (puVar5 == (undefined8 *)0x0) {
LAB_140062287:
    pbVar4 = (byte *)0x0;
  }
  else {
    uVar6 = (ulonglong)*(uint *)(param_3 + 1);
    pbVar4 = (byte *)FUN_14001cfd0(*param_1,uVar6 + 1);
    if (pbVar4 == (byte *)0x0) goto LAB_140062287;
    FUN_1400d2d90((undefined8 *)pbVar4,puVar5,uVar6);
    pbVar4[uVar6] = 0;
  }
  *(byte **)(param_2 + (longlong)iVar1 * 8 + -4) = pbVar4;
  if (param_4 == 0) {
    return;
  }
  if ((pbVar4 != (byte *)0x0) && (bVar8 = *pbVar4, (char)(&DAT_1400fd560)[bVar8] < '\0')) {
    bVar3 = 0x5d;
    if (bVar8 != 0x5b) {
      bVar3 = bVar8;
    }
    iVar7 = 1;
    uVar6 = 0;
    do {
      bVar8 = pbVar4[iVar7];
      if (pbVar4[iVar7] == bVar3) {
        if (pbVar4[(longlong)iVar7 + 1] != bVar3) goto LAB_1400622fb;
        iVar7 = iVar7 + 1;
        bVar8 = bVar3;
      }
      pbVar4[uVar6] = bVar8;
      uVar6 = uVar6 + 1;
      iVar7 = iVar7 + 1;
    } while( true );
  }
LAB_140062301:
  if ((1 < *(byte *)((longlong)param_1 + 0x10c)) && (*(byte *)((longlong)param_1 + 0x10c) != 3)) {
    uVar2 = *(undefined8 *)(param_2 + (longlong)iVar1 * 8 + -4);
    if (*param_1 == 0) {
      puVar5 = (undefined8 *)FUN_140002c10(0x20);
    }
    else {
      puVar5 = FUN_14001cfd0(*param_1,0x20);
    }
    if (puVar5 != (undefined8 *)0x0) {
      puVar5[1] = 0;
      puVar5[2] = 0;
      puVar5[3] = 0;
      *puVar5 = uVar2;
      uVar2 = param_3[1];
      puVar5[1] = *param_3;
      puVar5[2] = uVar2;
      puVar5[3] = param_1[0x31];
      param_1[0x31] = (longlong)puVar5;
    }
  }
  return;
LAB_1400622fb:
  pbVar4[uVar6 & 0xffffffff] = 0;
  goto LAB_140062301;
}

