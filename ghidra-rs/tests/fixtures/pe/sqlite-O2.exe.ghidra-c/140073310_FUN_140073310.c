
undefined8 *
FUN_140073310(longlong *param_1,undefined8 *param_2,int *param_3,undefined8 *param_4,
             undefined1 param_5)

{
  longlong lVar1;
  undefined8 *puVar2;
  byte bVar3;
  undefined8 *puVar4;
  byte *pbVar5;
  ulonglong uVar6;
  int iVar7;
  byte bVar8;
  
  lVar1 = *param_1;
  if (lVar1 == 0) {
    puVar4 = (undefined8 *)FUN_140002c10(0x30);
  }
  else {
    puVar4 = FUN_14001cfd0(lVar1,0x30);
  }
  if (puVar4 != (undefined8 *)0x0) {
    puVar4[4] = 0;
    puVar4[5] = 0;
    puVar4[2] = 0;
    puVar4[3] = 0;
    *puVar4 = 0;
    puVar4[1] = 0;
  }
  if (*(char *)(lVar1 + 99) != '\0') {
    if (param_3 != (int *)0x0) {
      FUN_140055d40(lVar1,param_3);
    }
    if (param_4 == (undefined8 *)0x0) {
      return puVar4;
    }
    FUN_140050200(lVar1,param_4,1);
    return puVar4;
  }
  puVar4[2] = param_4;
  puVar4[1] = param_3;
  if ((param_2 != (undefined8 *)0x0) &&
     (puVar2 = (undefined8 *)*param_2, puVar2 != (undefined8 *)0x0)) {
    uVar6 = (ulonglong)*(uint *)(param_2 + 1);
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
            if (pbVar5[(longlong)iVar7 + 1] != bVar3) goto LAB_140073468;
            iVar7 = iVar7 + 1;
            bVar8 = bVar3;
          }
          pbVar5[uVar6] = bVar8;
          uVar6 = uVar6 + 1;
          iVar7 = iVar7 + 1;
        } while( true );
      }
      goto LAB_14007344d;
    }
  }
  pbVar5 = (byte *)0x0;
LAB_14007344d:
  *puVar4 = pbVar5;
  *(undefined1 *)(puVar4 + 5) = param_5;
  return puVar4;
LAB_140073468:
  pbVar5[uVar6 & 0xffffffff] = 0;
  goto LAB_14007344d;
}

