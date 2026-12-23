
void FUN_1400aa150(byte *param_1,uint param_2,uint *param_3,undefined8 param_4)

{
  byte bVar1;
  bool bVar2;
  byte *pbVar3;
  uint *puVar4;
  byte bVar5;
  byte *pbVar6;
  uint *puVar7;
  ulonglong uVar8;
  
  if (param_2 != 0) {
    uVar8 = 0;
    puVar7 = param_3;
    do {
      bVar1 = *param_1;
      bVar5 = bVar1;
      if (bVar1 == 0xaf) {
        bVar5 = param_1[2];
      }
      pbVar6 = param_1;
      pbVar3 = param_1;
      if (bVar5 == 0xb0) {
LAB_1400aa1c9:
        if (1 < **(int **)(pbVar6 + 0x20)) {
          if ((bVar1 == 0x89) || (param_1[2] == 0x89)) {
            pbVar3 = *(byte **)(param_1 + 0x20);
          }
          pbVar3 = *(byte **)(*(longlong *)(pbVar3 + 0x20) + 8 + uVar8 * 0x20);
        }
      }
      else if (bVar5 == 0x89) {
        pbVar6 = *(byte **)(param_1 + 0x20);
        goto LAB_1400aa1c9;
      }
      bVar1 = *(byte *)((longlong)param_3 + uVar8);
      puVar4 = FUN_14007bd30((char *)pbVar3,pbVar6,puVar7,param_4);
      bVar5 = (byte)puVar4;
      if (((char)bVar1 < 'A') || ((char)bVar5 < 'A')) {
        if ((char)bVar5 < 'A') {
          bVar5 = bVar1;
        }
        if (((bVar5 & 0xbf) != 1) && (bVar1 != 0x41)) goto LAB_1400aa250;
LAB_1400aa190:
        *(undefined1 *)((longlong)param_3 + uVar8) = 0x41;
      }
      else {
        if ((bVar1 == 0x41) || (bVar1 < 0x43 && bVar5 < 0x43)) goto LAB_1400aa190;
LAB_1400aa250:
        bVar2 = false;
        while( true ) {
          bVar5 = *pbVar3;
          puVar4 = (uint *)(ulonglong)(bVar5 - 0xac);
          if (1 < bVar5 - 0xac) break;
          if (bVar5 == 0xac) {
            bVar2 = true;
          }
          pbVar3 = *(byte **)(pbVar3 + 0x10);
        }
        if (bVar5 == 0xaf) {
          bVar5 = pbVar3[2];
        }
        puVar7 = &switchD_1400aa2a8::switchdataD_1400fcac0;
        switch(bVar5) {
        case 0x98:
        case 0x9a:
          if ('B' < (char)bVar1) goto LAB_1400aa190;
          break;
        case 0x99:
          if (!bVar2) goto LAB_1400aa190;
          break;
        case 0x9b:
        case 0x9c:
        case 0x9d:
        case 0x9e:
        case 0x9f:
        case 0xa0:
        case 0xa1:
        case 0xa2:
        case 0xa3:
        case 0xa4:
        case 0xa5:
          break;
        case 0xa6:
          if (('B' < (char)bVar1) && (*(short *)(pbVar3 + 0x30) < 0)) goto LAB_1400aa190;
          break;
        default:
          puVar7 = puVar4;
          if ((bVar5 == 0x74) && (bVar1 == 0x42 && !bVar2)) goto LAB_1400aa190;
        }
      }
      uVar8 = uVar8 + 1;
    } while (uVar8 != param_2);
  }
  return;
}

