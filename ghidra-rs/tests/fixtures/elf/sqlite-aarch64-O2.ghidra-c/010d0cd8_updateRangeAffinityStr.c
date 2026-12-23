
void updateRangeAffinityStr(byte *param_1,uint param_2,long param_3)

{
  byte bVar1;
  byte bVar2;
  bool bVar3;
  byte bVar4;
  byte *pbVar5;
  byte *pbVar6;
  ulong uVar7;
  
  if (param_2 != 0) {
    uVar7 = 0;
    do {
      bVar2 = *param_1;
      bVar4 = bVar2;
      if (bVar2 == 0xaf) {
        bVar4 = param_1[2];
      }
      pbVar5 = param_1;
      pbVar6 = param_1;
      if (bVar4 == 0xb0) {
LAB_010d0d5c:
        if (1 < **(int **)(pbVar5 + 0x20)) {
          if ((bVar2 == 0x89) || (pbVar5 = param_1, param_1[2] == 0x89)) {
            pbVar5 = *(byte **)(param_1 + 0x20);
          }
          pbVar6 = *(byte **)(*(long *)(pbVar5 + 0x20) + uVar7 * 0x18 + 8);
        }
      }
      else if (bVar4 == 0x89) {
        pbVar5 = *(byte **)(param_1 + 0x20);
        goto LAB_010d0d5c;
      }
      bVar2 = *(byte *)(param_3 + uVar7);
      bVar4 = sqlite3ExprAffinity(pbVar6);
      if ((bVar2 < 0x41) || (bVar4 < 0x41)) {
        bVar1 = bVar2;
        if (0x40 < bVar4) {
          bVar1 = bVar4;
        }
        if (((bVar1 & 0xbf) != 1) && (bVar2 != 0x41)) goto LAB_010d0df4;
LAB_010d0d1c:
        *(undefined1 *)(param_3 + uVar7) = 0x41;
      }
      else {
        if ((bVar2 == 0x41) || (bVar2 < 0x43 && bVar4 < 0x43)) goto LAB_010d0d1c;
LAB_010d0df4:
        bVar3 = false;
        while( true ) {
          bVar4 = *pbVar6;
          if (1 < bVar4 - 0xac) break;
          pbVar6 = *(byte **)(pbVar6 + 0x10);
          if (bVar4 == 0xac) {
            bVar3 = true;
          }
        }
        if (bVar4 == 0xaf) {
          bVar4 = pbVar6[2];
        }
        if (bVar4 < 0x99) {
          if (bVar4 == 0x74) {
            if (bVar2 == 0x42 && !bVar3) goto LAB_010d0d1c;
          }
          else if (bVar4 == 0x98) {
LAB_010d0e58:
            if (0x42 < bVar2) goto LAB_010d0d1c;
          }
        }
        else if (bVar4 == 0x99) {
          if ((bool)(bVar3 ^ 1)) goto LAB_010d0d1c;
        }
        else if (bVar4 == 0xa6) {
          if ((0x42 < bVar2) && (*(short *)(pbVar6 + 0x30) < 0)) goto LAB_010d0d1c;
        }
        else if (bVar4 == 0x9a) goto LAB_010d0e58;
      }
      uVar7 = uVar7 + 1;
    } while (uVar7 != param_2);
  }
  return;
}

