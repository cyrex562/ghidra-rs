
void FUN_1400626e0(longlong *param_1,int *param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 *puVar2;
  byte bVar3;
  uint uVar4;
  byte *pbVar5;
  ulonglong uVar6;
  int iVar7;
  byte bVar8;
  
  if (param_2 == (int *)0x0) {
    return;
  }
  uVar6 = (ulonglong)*(uint *)(param_3 + 1);
  if (uVar6 == 0) {
    return;
  }
  iVar1 = *param_2;
  puVar2 = (undefined8 *)*param_3;
  if (*(uint *)(param_3 + 1) == 1) {
    uVar6 = 1;
    if (puVar2 == (undefined8 *)0x0) {
      uVar4 = 1;
      goto LAB_1400627be;
    }
LAB_140062734:
    pbVar5 = (byte *)FUN_14001cfd0(*param_1,uVar6 + 1);
    if (pbVar5 != (byte *)0x0) {
      FUN_1400d2d90((undefined8 *)pbVar5,puVar2,uVar6);
      pbVar5[uVar6] = 0;
      bVar8 = *pbVar5;
      if ((char)(&DAT_1400fd560)[bVar8] < '\0') {
        bVar3 = 0x5d;
        if (bVar8 != 0x5b) {
          bVar3 = bVar8;
        }
        iVar7 = 1;
        uVar6 = 0;
        do {
          bVar8 = pbVar5[iVar7];
          if (pbVar5[iVar7] == bVar3) {
            if (pbVar5[(longlong)iVar7 + 1] != bVar3) goto LAB_1400627af;
            iVar7 = iVar7 + 1;
            bVar8 = bVar3;
          }
          pbVar5[uVar6] = bVar8;
          uVar6 = uVar6 + 1;
          iVar7 = iVar7 + 1;
        } while( true );
      }
      goto LAB_1400627b5;
    }
  }
  else if (puVar2 != (undefined8 *)0x0) goto LAB_140062734;
  pbVar5 = (byte *)0x0;
LAB_1400627b5:
  *(byte **)(param_2 + (longlong)iVar1 * 0x1c + -2) = pbVar5;
  uVar4 = 2;
LAB_1400627be:
  param_2[(longlong)iVar1 * 0x1c + -10] = param_2[(longlong)iVar1 * 0x1c + -10] | uVar4;
  return;
LAB_1400627af:
  pbVar5[uVar6 & 0xffffffff] = 0;
  goto LAB_1400627b5;
}

