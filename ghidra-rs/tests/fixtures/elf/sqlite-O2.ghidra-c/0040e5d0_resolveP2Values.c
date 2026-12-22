
void resolveP2Values(undefined8 *param_1,int *param_2)

{
  long lVar1;
  byte *pbVar2;
  long lVar3;
  byte *pbVar4;
  int iVar5;
  
  lVar1 = param_1[3];
  iVar5 = *param_2;
  pbVar2 = (byte *)param_1[0x12];
  lVar3 = *(long *)(lVar1 + 0x50);
  *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfe7f | 0x80;
  pbVar4 = pbVar2 + ((long)*(int *)(param_1 + 0x13) * 3 + -3) * 8;
  do {
    if (0x3f < *pbVar4) goto LAB_0040e660;
    switch(*pbVar4) {
    case 0:
    case 1:
      goto switchD_0040e638_caseD_0;
    case 2:
      if (*(int *)(pbVar4 + 8) != 0) {
        *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0x7f;
      }
switchD_0040e638_caseD_0:
      *(byte *)((long)param_1 + 0xcf) = *(byte *)((long)param_1 + 0xcf) | 1;
      if (pbVar2 != pbVar4) goto LAB_0040e665;
LAB_0040e690:
      if (lVar3 != 0) {
        sqlite3DbFreeNN(*param_1,lVar3);
      }
      *(undefined8 *)(lVar1 + 0x50) = 0;
      *(undefined4 *)(lVar1 + 0x44) = 0;
      *param_2 = iVar5;
      return;
    case 3:
    case 5:
      pbVar4[1] = 0xfb;
      *(code **)(pbVar4 + 0x10) = sqlite3BtreeNext;
      break;
    case 4:
      pbVar4[1] = 0xfb;
      *(code **)(pbVar4 + 0x10) = sqlite3BtreePrevious;
      break;
    case 6:
    case 7:
    case 8:
      *(ushort *)((long)param_1 + 0xce) = *(ushort *)((long)param_1 + 0xce) & 0xfe7f | 0x100;
      break;
    case 9:
      if (iVar5 < *(int *)(pbVar4 + -0x14)) {
        iVar5 = *(int *)(pbVar4 + -0x14);
      }
    default:
      if ((int)*(uint *)(pbVar4 + 8) < 0) {
        *(undefined4 *)(pbVar4 + 8) = *(undefined4 *)(lVar3 + (long)(int)~*(uint *)(pbVar4 + 8) * 4)
        ;
      }
      break;
    case 10:
      if (iVar5 < *(int *)(pbVar4 + 8)) {
        iVar5 = *(int *)(pbVar4 + 8);
      }
    }
LAB_0040e660:
    if (pbVar2 == pbVar4) goto LAB_0040e690;
LAB_0040e665:
    pbVar4 = pbVar4 + -0x18;
  } while( true );
}

