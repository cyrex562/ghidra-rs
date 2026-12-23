
void FUN_140059260(longlong param_1,ushort param_2,longlong *param_3)

{
  longlong *plVar1;
  char *pcVar2;
  ulonglong *puVar3;
  longlong lVar4;
  ulonglong *puVar5;
  
  if (0x70 < param_2 - 0xcb) {
    return;
  }
  plVar1 = *(longlong **)(param_1 + 8);
  switch((uint)param_2) {
  case 0xcb:
  case 0xee:
  case 0xef:
  case 0xfb:
    if ((undefined8 *)*param_3 != (undefined8 *)0x0) {
      FUN_140050200(*plVar1,(undefined8 *)*param_3,1);
      return;
    }
    break;
  case 0xd7:
  case 0xd8:
  case 0xf5:
  case 0xf7:
  case 0x103:
  case 0x10a:
  case 0x115:
  case 0x117:
  case 0x11a:
  case 0x121:
  case 0x126:
  case 0x136:
    pcVar2 = (char *)*param_3;
    goto joined_r0x000140059318;
  case 0xdc:
  case 0xe6:
  case 0xe7:
  case 0xf3:
  case 0xf6:
  case 0xf8:
  case 0xfc:
  case 0xfd:
  case 0x105:
  case 0x10b:
  case 0x114:
  case 0x116:
  case 0x135:
    if ((int *)*param_3 != (int *)0x0) {
      FUN_140055d40(*plVar1,(int *)*param_3);
      return;
    }
    break;
  case 0xed:
  case 0xf4:
  case 0xff:
  case 0x100:
  case 0x106:
    FUN_1400504b0(*plVar1,(int *)*param_3);
    return;
  case 0xf0:
    FUN_1400508e0(*plVar1,(int *)*param_3);
    return;
  case 0xfa:
  case 0x131:
    if ((ulonglong *)*param_3 != (ulonglong *)0x0) {
      lVar4 = *plVar1;
      puVar5 = (ulonglong *)*param_3;
      do {
        puVar3 = (ulonglong *)puVar5[8];
        FUN_14004ff90(lVar4,puVar5);
        puVar5 = puVar3;
      } while (puVar3 != (ulonglong *)0x0);
    }
    break;
  case 0x104:
  case 0x107:
  case 0x10d:
    lVar4 = *plVar1;
    puVar5 = (ulonglong *)*param_3;
    goto LAB_140059363;
  case 0x110:
  case 0x132:
  case 0x133:
  case 0x134:
  case 0x137:
    FUN_14004ff90(*plVar1,(ulonglong *)*param_3);
    return;
  case 0x11d:
  case 0x122:
    FUN_140055960(*plVar1,(undefined8 *)*param_3);
    return;
  case 0x11f:
    lVar4 = *plVar1;
    puVar5 = (ulonglong *)param_3[1];
LAB_140059363:
    FUN_1400509d0(lVar4,puVar5);
    return;
  case 0x139:
  case 0x13a:
  case 0x13b:
    pcVar2 = (char *)param_3[1];
joined_r0x000140059318:
    if (pcVar2 != (char *)0x0) {
      FUN_14004fd70(*plVar1,pcVar2);
      return;
    }
  }
  return;
}

