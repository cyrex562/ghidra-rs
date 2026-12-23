
void resolveP2Values(long *param_1,int *param_2)

{
  byte bVar1;
  int iVar2;
  long lVar3;
  undefined8 uVar4;
  byte *pbVar5;
  ushort uVar6;
  byte *pbVar7;
  undefined8 *puVar8;
  long lVar9;
  int iVar10;
  
  lVar9 = param_1[3];
  iVar10 = *param_2;
  lVar3 = *(long *)(lVar9 + 0x50);
  *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfeff | 0x80;
  pbVar7 = (byte *)(param_1[0x12] + (long)(int)param_1[0x13] * 0x18);
  do {
    pbVar5 = pbVar7 + -0x18;
    bVar1 = *pbVar5;
    if (bVar1 < 0x40) {
      iVar2 = iVar10;
      if (bVar1 < 6) {
        if (bVar1 < 3) {
          if (1 < bVar1) {
            if (bVar1 != 2) goto LAB_010816c0;
            if (*(int *)(pbVar7 + -0x10) != 0) {
              *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xff7f;
            }
          }
          uVar6 = *(ushort *)((long)param_1 + 0xce);
          goto LAB_01081608;
        }
        if (bVar1 != 3) {
          if (bVar1 == 4) {
            *(code **)(pbVar7 + -8) = sqlite3BtreePrevious;
            pbVar7[-0x17] = 0xfb;
            goto LAB_01081610;
          }
          if (bVar1 != 5) goto LAB_010816c0;
        }
        *(code **)(pbVar7 + -8) = sqlite3BtreeNext;
        pbVar7[-0x17] = 0xfb;
      }
      else if (bVar1 - 6 < 3) {
        uVar6 = *(ushort *)((long)param_1 + 0xce) & 0xfe7f;
LAB_01081608:
        *(ushort *)((long)param_1 + 0xce) = uVar6 | 0x100;
      }
      else {
        if (bVar1 == 9) {
          iVar2 = *(int *)(pbVar7 + -0x2c);
          if (*(int *)(pbVar7 + -0x2c) <= iVar10) {
            iVar2 = iVar10;
          }
        }
        else if (bVar1 == 10) {
          iVar2 = *(int *)(pbVar7 + -0x10);
          if (*(int *)(pbVar7 + -0x10) <= iVar10) {
            iVar2 = iVar10;
          }
          iVar10 = iVar2;
          goto LAB_01081610;
        }
LAB_010816c0:
        iVar10 = iVar2;
        if ((int)*(uint *)(pbVar7 + -0x10) < 0) {
          *(undefined4 *)(pbVar7 + -0x10) =
               *(undefined4 *)(lVar3 + (ulong)~*(uint *)(pbVar7 + -0x10) * 4);
        }
      }
    }
LAB_01081610:
    pbVar7 = pbVar5;
  } while (pbVar5 != (byte *)param_1[0x12]);
  puVar8 = *(undefined8 **)(lVar9 + 0x50);
  if (puVar8 == (undefined8 *)0x0) goto LAB_0108176c;
  lVar3 = *param_1;
  if (lVar3 != 0) {
    if (*(long *)(lVar3 + 0x2f8) != 0) {
      measureAllocationSize(lVar3,puVar8);
      goto LAB_0108176c;
    }
    if (puVar8 < *(undefined8 **)(lVar3 + 0x1e8)) {
      if (*(undefined8 **)(lVar3 + 0x1d8) <= puVar8) {
        uVar4 = *(undefined8 *)(lVar3 + 0x1d0);
        *(undefined8 **)(lVar3 + 0x1d0) = puVar8;
        *puVar8 = uVar4;
        goto LAB_0108176c;
      }
      if (*(undefined8 **)(lVar3 + 0x1e0) <= puVar8) {
        uVar4 = *(undefined8 *)(lVar3 + 0x1c0);
        *(undefined8 **)(lVar3 + 0x1c0) = puVar8;
        *puVar8 = uVar4;
        goto LAB_0108176c;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(puVar8);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(puVar8);
LAB_0108176c:
  *(undefined8 *)(lVar9 + 0x50) = 0;
  *(undefined4 *)(lVar9 + 0x44) = 0;
  *param_2 = iVar10;
  return;
}

