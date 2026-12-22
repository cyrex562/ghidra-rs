
void yy_destructor_isra_0(undefined8 *param_1,ushort param_2,long *param_3)

{
  undefined8 uVar1;
  long lVar2;
  ulong uVar3;
  long lVar4;
  
  if (param_2 < 0x117) {
    if (param_2 < 0xcb) {
      return;
    }
    switch(param_2) {
    case 0xcb:
    case 0xee:
    case 0xef:
    case 0xfb:
      if (*param_3 != 0) {
        clearSelect(*param_1,*param_3,1);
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
      goto switchD_0041356e_caseD_d7;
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
switchD_0041356e_caseD_dc:
      if (*param_3 != 0) {
        exprListDeleteNN(*param_1);
        return;
      }
      break;
    case 0xed:
    case 0xf4:
    case 0xff:
    case 0x100:
    case 0x106:
      sqlite3SrcListDelete(*param_1,*param_3);
      return;
    case 0xf0:
      if (*param_3 != 0) {
        sqlite3WithDelete_part_0(*param_1);
        return;
      }
      break;
    case 0xfa:
switchD_0041356e_caseD_fa:
      if (*param_3 != 0) {
        uVar1 = *param_1;
        lVar4 = *param_3;
        do {
          lVar2 = *(long *)(lVar4 + 0x40);
          sqlite3WindowDelete(uVar1,lVar4);
          lVar4 = lVar2;
        } while (lVar2 != 0);
      }
      return;
    case 0x104:
    case 0x107:
    case 0x10d:
      if (*param_3 == 0) {
        return;
      }
LAB_004135f4:
      sqlite3IdListDelete_part_0(*param_1);
      return;
    case 0x110:
switchD_0041356e_caseD_110:
      sqlite3WindowDelete(*param_1,*param_3);
      return;
    }
  }
  else {
    if (0x126 < param_2) {
      switch(param_2) {
      case 0x131:
        goto switchD_0041356e_caseD_fa;
      case 0x132:
      case 0x133:
      case 0x134:
      case 0x137:
        goto switchD_0041356e_caseD_110;
      case 0x135:
        goto switchD_0041356e_caseD_dc;
      case 0x136:
        goto switchD_0041356e_caseD_d7;
      case 0x138:
        goto switchD_0041356e_caseD_cc;
      case 0x139:
      case 0x13a:
      case 0x13b:
        if (param_3[1] == 0) {
          return;
        }
        goto LAB_00413634;
      default:
        return;
      }
    }
    uVar3 = 1L << ((char)param_2 - 0x17U & 0x3f);
    if ((uVar3 & 0x8409) == 0) {
      if ((uVar3 & 0x840) != 0) {
        sqlite3DeleteTriggerStep(*param_1,*param_3);
        return;
      }
      if (param_2 != 0x11f) {
        return;
      }
      if (param_3[1] == 0) {
        return;
      }
      goto LAB_004135f4;
    }
switchD_0041356e_caseD_d7:
    if (*param_3 != 0) {
LAB_00413634:
      sqlite3ExprDeleteNN(*param_1);
      return;
    }
  }
switchD_0041356e_caseD_cc:
  return;
}

