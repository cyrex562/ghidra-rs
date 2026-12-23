
void FUN_140053900(longlong *param_1,int *param_2)

{
  longlong lVar1;
  longlong lVar2;
  undefined8 *puVar3;
  int iVar4;
  int iVar5;
  longlong lVar6;
  
  iVar5 = *param_2;
  lVar1 = param_1[3];
  lVar2 = *(longlong *)(lVar1 + 0x50);
  *(uint *)(param_1 + 0x1a) = *(uint *)(param_1 + 0x1a) & 0xfffffe7f | 0x80;
  lVar6 = (longlong)(int)param_1[0x13] * 0x18 + param_1[0x12];
  do {
    if (*(byte *)(lVar6 + -0x18) < 0x40) {
      switch(*(byte *)(lVar6 + -0x18)) {
      case 2:
        if (*(int *)(lVar6 + -0x10) != 0) {
          *(byte *)(param_1 + 0x1a) = *(byte *)(param_1 + 0x1a) & 0x7f;
        }
      case 0:
      case 1:
        *(byte *)((longlong)param_1 + 0xd1) = *(byte *)((longlong)param_1 + 0xd1) | 1;
        break;
      case 3:
      case 5:
        *(code **)(lVar6 + -8) = FUN_140041720;
        *(undefined1 *)(lVar6 + -0x17) = 0xfb;
        break;
      case 4:
        *(code **)(lVar6 + -8) = FUN_140041770;
        *(undefined1 *)(lVar6 + -0x17) = 0xfb;
        break;
      case 6:
      case 7:
      case 8:
        *(uint *)(param_1 + 0x1a) = *(uint *)(param_1 + 0x1a) & 0xfffffe7f | 0x100;
        break;
      case 9:
        if (iVar5 < *(int *)(lVar6 + -0x2c)) {
          iVar5 = *(int *)(lVar6 + -0x2c);
        }
      default:
        if ((int)*(uint *)(lVar6 + -0x10) < 0) {
          *(undefined4 *)(lVar6 + -0x10) =
               *(undefined4 *)(lVar2 + (ulonglong)~*(uint *)(lVar6 + -0x10) * 4);
        }
        break;
      case 10:
        if (iVar5 < *(int *)(lVar6 + -0x10)) {
          iVar5 = *(int *)(lVar6 + -0x10);
        }
      }
    }
    lVar6 = lVar6 + -0x18;
  } while (lVar6 != param_1[0x12]);
  puVar3 = *(undefined8 **)(lVar1 + 0x50);
  if (puVar3 == (undefined8 *)0x0) goto LAB_140053a73;
  lVar2 = *param_1;
  if (lVar2 != 0) {
    if (*(longlong *)(lVar2 + 0x300) != 0) {
      FUN_14001cf80(lVar2,(ulonglong)puVar3);
      goto LAB_140053a73;
    }
    if (puVar3 < *(undefined8 **)(lVar2 + 0x1f0)) {
      if (*(undefined8 **)(lVar2 + 0x1e0) <= puVar3) {
        *puVar3 = *(undefined8 *)(lVar2 + 0x1d8);
        *(undefined8 **)(lVar2 + 0x1d8) = puVar3;
        goto LAB_140053a73;
      }
      if (*(undefined8 **)(lVar2 + 0x1e8) <= puVar3) {
        *puVar3 = *(undefined8 *)(lVar2 + 0x1c8);
        *(undefined8 **)(lVar2 + 0x1c8) = puVar3;
        goto LAB_140053a73;
      }
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar4 = (*DAT_14011ca60)(puVar3);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar3);
LAB_140053a73:
  *(undefined8 *)(lVar1 + 0x50) = 0;
  *(undefined4 *)(lVar1 + 0x44) = 0;
  *param_2 = iVar5;
  return;
}

