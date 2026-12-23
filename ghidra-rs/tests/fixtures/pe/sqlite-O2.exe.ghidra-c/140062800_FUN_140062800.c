
int * FUN_140062800(longlong *param_1,int *param_2,undefined8 *param_3,undefined8 *param_4)

{
  longlong lVar1;
  undefined8 *puVar2;
  int *piVar3;
  byte *pbVar4;
  byte bVar5;
  longlong lVar6;
  ulonglong uVar7;
  int iVar8;
  byte bVar9;
  
  lVar1 = *param_1;
  if (param_2 == (int *)0x0) {
    piVar3 = (int *)FUN_14001cfd0(lVar1,0x78);
    if (piVar3 == (int *)0x0) {
      return (int *)0x0;
    }
    piVar3[0] = 1;
    piVar3[1] = 1;
    piVar3[0x12] = 0;
    piVar3[0x13] = 0;
    piVar3[0x14] = 0;
    piVar3[0x15] = 0;
    piVar3[2] = 0;
    piVar3[3] = 0;
    piVar3[4] = 0;
    piVar3[5] = 0;
    piVar3[6] = 0;
    piVar3[7] = 0;
    piVar3[8] = 0;
    piVar3[9] = 0;
    piVar3[10] = 0;
    piVar3[0xb] = 0;
    piVar3[0xc] = 0;
    piVar3[0xd] = 0;
    piVar3[0xe] = 0;
    piVar3[0xf] = 0;
    piVar3[0x10] = 0;
    piVar3[0x11] = 0;
    piVar3[0x16] = 0;
    piVar3[0x17] = 0;
    piVar3[0x18] = 0;
    piVar3[0x19] = 0;
    piVar3[0x1a] = 0;
    piVar3[0x1b] = 0;
    piVar3[0x1c] = 0;
    piVar3[0x1d] = 0;
    piVar3[0x13] = -1;
    lVar6 = 1;
  }
  else {
    piVar3 = FUN_140099fc0(param_1,param_2,1,*param_2);
    if (piVar3 == (int *)0x0) {
      FUN_1400504b0(lVar1,param_2);
      return (int *)0x0;
    }
    lVar6 = (longlong)*piVar3;
  }
  if ((param_4 == (undefined8 *)0x0) ||
     (puVar2 = (undefined8 *)*param_4, puVar2 == (undefined8 *)0x0)) {
    if ((param_3 == (undefined8 *)0x0) ||
       (puVar2 = (undefined8 *)*param_3, puVar2 == (undefined8 *)0x0)) {
      pbVar4 = (byte *)0x0;
    }
    else {
      uVar7 = (ulonglong)*(uint *)(param_3 + 1);
      pbVar4 = (byte *)FUN_14001cfd0(lVar1,uVar7 + 1);
      if (pbVar4 == (byte *)0x0) {
        pbVar4 = (byte *)0x0;
      }
      else {
        FUN_1400d2d90((undefined8 *)pbVar4,puVar2,uVar7);
        pbVar4[uVar7] = 0;
        bVar9 = *pbVar4;
        if ((char)(&DAT_1400fd560)[bVar9] < '\0') {
          bVar5 = 0x5d;
          if (bVar9 != 0x5b) {
            bVar5 = bVar9;
          }
          iVar8 = 1;
          uVar7 = 0;
          do {
            bVar9 = pbVar4[iVar8];
            if (pbVar4[iVar8] == bVar5) {
              if (pbVar4[(longlong)iVar8 + 1] != bVar5) goto LAB_140062adc;
              iVar8 = iVar8 + 1;
              bVar9 = bVar5;
            }
            pbVar4[uVar7] = bVar9;
            uVar7 = uVar7 + 1;
            iVar8 = iVar8 + 1;
          } while( true );
        }
      }
    }
    goto LAB_1400629a9;
  }
  uVar7 = (ulonglong)*(uint *)(param_4 + 1);
  pbVar4 = (byte *)FUN_14001cfd0(lVar1,uVar7 + 1);
  if (pbVar4 != (byte *)0x0) {
    FUN_1400d2d90((undefined8 *)pbVar4,puVar2,uVar7);
    pbVar4[uVar7] = 0;
    bVar9 = *pbVar4;
    if ((char)(&DAT_1400fd560)[bVar9] < '\0') {
      bVar5 = 0x5d;
      if (bVar9 != 0x5b) {
        bVar5 = bVar9;
      }
      iVar8 = 1;
      uVar7 = 0;
      do {
        bVar9 = pbVar4[iVar8];
        if (pbVar4[iVar8] == bVar5) {
          if (pbVar4[(longlong)iVar8 + 1] != bVar5) goto LAB_1400629bc;
          iVar8 = iVar8 + 1;
          bVar9 = bVar5;
        }
        pbVar4[uVar7] = bVar9;
        uVar7 = uVar7 + 1;
        iVar8 = iVar8 + 1;
      } while( true );
    }
  }
LAB_1400629c2:
  *(byte **)(piVar3 + lVar6 * 0x1c + -0x16) = pbVar4;
  if ((param_3 == (undefined8 *)0x0) ||
     (puVar2 = (undefined8 *)*param_3, puVar2 == (undefined8 *)0x0)) {
    (piVar3 + lVar6 * 0x1c + -0x18)[0] = 0;
    (piVar3 + lVar6 * 0x1c + -0x18)[1] = 0;
  }
  else {
    uVar7 = (ulonglong)*(uint *)(param_3 + 1);
    pbVar4 = (byte *)FUN_14001cfd0(lVar1,uVar7 + 1);
    if (pbVar4 == (byte *)0x0) {
      pbVar4 = (byte *)0x0;
    }
    else {
      FUN_1400d2d90((undefined8 *)pbVar4,puVar2,uVar7);
      pbVar4[uVar7] = 0;
      bVar9 = *pbVar4;
      if ((char)(&DAT_1400fd560)[bVar9] < '\0') {
        bVar5 = 0x5d;
        if (bVar9 != 0x5b) {
          bVar5 = bVar9;
        }
        iVar8 = 1;
        uVar7 = 0;
        do {
          bVar9 = pbVar4[iVar8];
          if (pbVar4[iVar8] == bVar5) {
            if (pbVar4[(longlong)iVar8 + 1] != bVar5) {
              pbVar4[uVar7 & 0xffffffff] = 0;
              *(byte **)(piVar3 + lVar6 * 0x1c + -0x18) = pbVar4;
              return piVar3;
            }
            iVar8 = iVar8 + 1;
            bVar9 = bVar5;
          }
          pbVar4[uVar7] = bVar9;
          uVar7 = uVar7 + 1;
          iVar8 = iVar8 + 1;
        } while( true );
      }
    }
    *(byte **)(piVar3 + lVar6 * 0x1c + -0x18) = pbVar4;
  }
  return piVar3;
LAB_1400629bc:
  pbVar4[uVar7 & 0xffffffff] = 0;
  goto LAB_1400629c2;
LAB_140062adc:
  pbVar4[uVar7 & 0xffffffff] = 0;
LAB_1400629a9:
  *(byte **)(piVar3 + lVar6 * 0x1c + -0x16) = pbVar4;
  (piVar3 + lVar6 * 0x1c + -0x18)[0] = 0;
  (piVar3 + lVar6 * 0x1c + -0x18)[1] = 0;
  return piVar3;
}

