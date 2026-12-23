
void FUN_14008bfd0(undefined **param_1,int *param_2,undefined8 *param_3)

{
  int iVar1;
  undefined *puVar2;
  byte *pbVar3;
  longlong lVar4;
  uint uVar5;
  longlong *plVar6;
  uint *puVar7;
  longlong lVar8;
  longlong *plVar9;
  undefined **ppuVar10;
  byte *pbVar11;
  uint *puVar12;
  byte bVar13;
  
  puVar2 = *param_1;
  if (((puVar2[0x31] & 0x40) != 0) && (*(char *)((longlong)param_3 + 0x3f) == '\0')) {
    plVar6 = (longlong *)param_1[2];
    if (plVar6 == (longlong *)0x0) {
      if ((param_1[0x14] == (undefined *)0x0) && ((puVar2[0x5c] & 8) == 0)) {
        *(undefined1 *)((longlong)param_1 + 0x23) = 1;
      }
      plVar6 = FUN_1400119b0((longlong *)param_1);
    }
    pbVar3 = (byte *)*param_3;
    lVar8 = param_3[0xc];
    puVar12 = (uint *)(lVar8 + 0x50);
    if (*(longlong *)(lVar8 + 0x60) == 0) {
      puVar7 = (uint *)(lVar8 + 0x54);
    }
    else {
      bVar13 = *pbVar3;
      if (bVar13 == 0) {
        uVar5 = 0;
      }
      else {
        uVar5 = 0;
        pbVar11 = pbVar3;
        do {
          pbVar11 = pbVar11 + 1;
          uVar5 = ((byte)(&DAT_1400fd2b0)[bVar13] + uVar5) * -0x61c8864f;
          bVar13 = *pbVar11;
        } while (bVar13 != 0);
      }
      puVar12 = (uint *)(*(longlong *)(lVar8 + 0x60) +
                        ((ulonglong)uVar5 % (ulonglong)*puVar12) * 0x10);
      puVar7 = puVar12;
    }
    uVar5 = *puVar7;
    puVar7 = (uint *)&DAT_14011eb38;
    if (uVar5 != 0) {
      puVar12 = puVar12 + 2;
LAB_14008c0c8:
      puVar12 = *(uint **)puVar12;
      uVar5 = uVar5 - 1;
      lVar8 = 0;
      do {
        bVar13 = *(byte *)(*(longlong *)(puVar12 + 6) + lVar8);
        if (bVar13 == pbVar3[lVar8]) {
          if ((ulonglong)bVar13 == 0) {
            puVar7 = puVar12;
            break;
          }
        }
        else if ((&DAT_1400fd2b0)[bVar13] != (&DAT_1400fd2b0)[pbVar3[lVar8]]) goto LAB_14008c105;
        lVar8 = lVar8 + 1;
      } while( true );
    }
LAB_14008c10f:
    uVar5 = 0;
    if (*(longlong *)(puVar7 + 4) == 0) {
      for (lVar8 = param_3[9]; lVar8 != 0; lVar8 = *(longlong *)(lVar8 + 8)) {
        if ((*(char *)(lVar8 + 0x2c) != '\0') || ((puVar2[0x32] & 8) != 0)) {
          uVar5 = *(int *)((longlong)param_1 + 0x44) - 1;
          *(uint *)((longlong)param_1 + 0x44) = uVar5;
          iVar1 = (int)plVar6[0x13];
          lVar8 = (longlong)iVar1;
          if (iVar1 < *(int *)((longlong)plVar6 + 0x9c)) {
            *(int *)(plVar6 + 0x13) = iVar1 + 1;
            lVar4 = plVar6[0x12];
            *(undefined8 *)(lVar4 + lVar8 * 0x18) = 0x100000030;
            *(uint *)(lVar4 + 8 + lVar8 * 0x18) = uVar5;
            *(undefined4 *)(lVar4 + 0xc + lVar8 * 0x18) = 0;
            *(undefined8 *)(lVar4 + 0x10 + lVar8 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar6,0x30,1,uVar5,0);
          }
          goto LAB_14008c119;
        }
      }
    }
    else {
LAB_14008c119:
      *(undefined1 *)((longlong)param_1 + 199) = 1;
      puVar12 = (uint *)FUN_14007f310((longlong)puVar2,param_2,0);
      FUN_140062f30(param_1,puVar12,(uint *)0x0);
      *(undefined1 *)((longlong)param_1 + 199) = 0;
      if ((puVar2[0x32] & 8) == 0) {
        iVar1 = (int)plVar6[0x13];
        lVar8 = (longlong)iVar1;
        if (iVar1 < *(int *)((longlong)plVar6 + 0x9c)) {
          *(int *)(plVar6 + 0x13) = iVar1 + 1;
          lVar4 = plVar6[0x12];
          *(undefined8 *)(lVar4 + lVar8 * 0x18) = 0x30;
          *(int *)(lVar4 + 8 + lVar8 * 0x18) = iVar1 + 2;
          *(undefined4 *)(lVar4 + 0xc + lVar8 * 0x18) = 0;
          *(undefined8 *)(lVar4 + 0x10 + lVar8 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar6,0x30,0,iVar1 + 2,0);
        }
        plVar9 = (longlong *)param_1[2];
        if (plVar9 == (longlong *)0x0) {
          if ((param_1[0x14] == (undefined *)0x0) && (((*param_1)[0x5c] & 8) == 0)) {
            *(undefined1 *)((longlong)param_1 + 0x23) = 1;
          }
          plVar9 = FUN_1400119b0((longlong *)param_1);
        }
        ppuVar10 = (undefined **)param_1[0x14];
        if ((undefined **)param_1[0x14] == (undefined **)0x0) {
          ppuVar10 = param_1;
        }
        *(undefined1 *)((longlong)ppuVar10 + 0x21) = 1;
        FUN_140073cc0(plVar9,0x45,0x313,2,0,(longlong *)0x0,0xffffffff);
        if (0 < (longlong)(int)plVar9[0x13]) {
          *(undefined2 *)(plVar9[0x12] + -0x16 + (longlong)(int)plVar9[0x13] * 0x18) = 4;
        }
      }
      if (uVar5 != 0) {
        plVar9 = (longlong *)plVar6[3];
        if (*(int *)((longlong)plVar9 + 0x44) + (int)plVar9[9] < 0) {
          FUN_14007fcb0(plVar9,(longlong)plVar6,~uVar5);
          return;
        }
        *(int *)(plVar9[10] + (longlong)(int)~uVar5 * 4) = (int)plVar6[0x13];
      }
    }
  }
  return;
LAB_14008c105:
  if (uVar5 == 0) goto LAB_14008c10f;
  goto LAB_14008c0c8;
}

