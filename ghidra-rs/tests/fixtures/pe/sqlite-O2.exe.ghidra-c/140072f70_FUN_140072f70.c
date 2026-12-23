
void FUN_140072f70(longlong *param_1,longlong *param_2,longlong *param_3,int *param_4,int param_5)

{
  undefined8 *puVar1;
  undefined8 *puVar2;
  byte bVar3;
  uint uVar4;
  byte *pbVar5;
  longlong lVar6;
  undefined8 *puVar7;
  ulonglong uVar8;
  longlong lVar9;
  undefined4 uVar10;
  longlong *plVar11;
  int iVar12;
  byte bVar13;
  
  FUN_140059fa0(param_1,param_2,param_3,0,0,1,param_5);
  puVar1 = (undefined8 *)param_1[0x27];
  if (puVar1 == (undefined8 *)0x0) {
    return;
  }
  *(undefined1 *)((longlong)puVar1 + 0x3f) = 1;
  lVar9 = *param_1;
  if ((param_4 != (int *)0x0) && (puVar2 = *(undefined8 **)param_4, puVar2 != (undefined8 *)0x0)) {
    uVar8 = (ulonglong)(uint)param_4[2];
    pbVar5 = (byte *)FUN_14001cfd0(lVar9,uVar8 + 1);
    if (pbVar5 != (byte *)0x0) {
      FUN_1400d2d90((undefined8 *)pbVar5,puVar2,uVar8);
      pbVar5[uVar8] = 0;
      bVar13 = *pbVar5;
      if ((char)(&DAT_1400fd560)[bVar13] < '\0') {
        bVar3 = 0x5d;
        if (bVar13 != 0x5b) {
          bVar3 = bVar13;
        }
        iVar12 = 1;
        uVar8 = 0;
        do {
          bVar13 = pbVar5[iVar12];
          if (pbVar5[iVar12] == bVar3) {
            if (pbVar5[(longlong)iVar12 + 1] != bVar3) goto LAB_1400731a3;
            iVar12 = iVar12 + 1;
            bVar13 = bVar3;
          }
          pbVar5[uVar8] = bVar13;
          uVar8 = uVar8 + 1;
          iVar12 = iVar12 + 1;
        } while( true );
      }
      goto LAB_140073062;
    }
  }
  pbVar5 = (byte *)0x0;
LAB_140073062:
  FUN_140054ab0(param_1,(longlong)puVar1,(undefined8 *)pbVar5);
  puVar7 = (undefined8 *)0x0;
  FUN_140054ab0(param_1,(longlong)puVar1,(undefined8 *)0x0);
  puVar2 = (undefined8 *)*puVar1;
  if (puVar2 != (undefined8 *)0x0) {
    lVar6 = FUN_1400d1d60((longlong)puVar2);
    uVar8 = lVar6 + 1;
    if (lVar9 == 0) {
      puVar7 = (undefined8 *)FUN_140002c10(uVar8);
    }
    else {
      puVar7 = FUN_14001cfd0(lVar9,uVar8);
    }
    if (puVar7 == (undefined8 *)0x0) {
      puVar7 = (undefined8 *)0x0;
    }
    else {
      FUN_1400d2d90(puVar7,puVar2,uVar8);
    }
  }
  FUN_140054ab0(param_1,(longlong)puVar1,puVar7);
  *(int *)(param_1 + 0x1e) = (*param_4 + param_4[2]) - (int)param_1[0x1d];
  if ((undefined8 *)puVar1[9] != (undefined8 *)0x0) {
    if (puVar1[0xc] == 0) {
      lVar9 = -0x8000;
    }
    else {
      plVar11 = (longlong *)(*(longlong *)(lVar9 + 0x20) + 0x18);
      lVar9 = -0x100000000;
      do {
        lVar9 = lVar9 + 0x100000000;
        lVar6 = *plVar11;
        plVar11 = plVar11 + 4;
      } while (lVar6 != puVar1[0xc]);
      lVar9 = lVar9 >> 0x20;
    }
    lVar6 = *param_1;
    if (((*(code **)(lVar6 + 0x1f8) != (code *)0x0) && (*(char *)(lVar6 + 0xc5) == '\0')) &&
       (*(char *)((longlong)param_1 + 0x10c) == '\0')) {
      uVar4 = (**(code **)(lVar6 + 0x1f8))
                        (*(undefined8 *)(lVar6 + 0x200),0x1d,*puVar1,*(undefined8 *)puVar1[9],
                         *(undefined8 *)(*(longlong *)(lVar6 + 0x20) + lVar9 * 0x20),param_1[0x2a]);
      if (uVar4 == 1) {
        uVar10 = 0x17;
      }
      else {
        if ((uVar4 & 0xfffffffd) == 0) {
          return;
        }
        uVar10 = 1;
      }
      FUN_1400117e0(param_1);
      *(undefined4 *)(param_1 + 3) = uVar10;
    }
  }
  return;
LAB_1400731a3:
  pbVar5[uVar8 & 0xffffffff] = 0;
  goto LAB_140073062;
}

