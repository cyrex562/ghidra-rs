
void yy_destructor(long param_1,uint param_2,long *param_3)

{
  long lVar1;
  undefined8 *puVar2;
  undefined8 uVar3;
  
  if (0x70 < (param_2 & 0xffff) - 0xcb) {
    return;
  }
  puVar2 = *(undefined8 **)(param_1 + 8);
  switch(param_2 & 0xffff) {
  case 0xcb:
  case 0xee:
  case 0xef:
  case 0xfb:
    if (*param_3 != 0) {
      clearSelect(*puVar2,*param_3,1);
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
    lVar1 = *param_3;
    goto joined_r0x01086c28;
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
    if (*param_3 != 0) {
      exprListDeleteNN(*puVar2);
      return;
    }
    break;
  case 0xed:
  case 0xf4:
  case 0xff:
  case 0x100:
  case 0x106:
    sqlite3SrcListDelete(*puVar2,*param_3);
    return;
  case 0xf0:
    sqlite3WithDelete(*puVar2,*param_3);
    return;
  case 0xfa:
  case 0x131:
    lVar1 = *param_3;
    if (lVar1 != 0) {
      uVar3 = *puVar2;
      do {
        lVar1 = *(long *)(lVar1 + 0x40);
        sqlite3WindowDelete(uVar3);
      } while (lVar1 != 0);
    }
    break;
  case 0x104:
  case 0x107:
  case 0x10d:
    uVar3 = *puVar2;
    lVar1 = *param_3;
    goto LAB_01086c78;
  case 0x110:
  case 0x132:
  case 0x133:
  case 0x134:
  case 0x137:
    sqlite3WindowDelete(*puVar2,*param_3);
    return;
  case 0x11d:
  case 0x122:
    sqlite3DeleteTriggerStep(*puVar2,*param_3);
    return;
  case 0x11f:
    uVar3 = *puVar2;
    lVar1 = param_3[1];
LAB_01086c78:
    sqlite3IdListDelete(uVar3,lVar1);
    return;
  case 0x139:
  case 0x13a:
  case 0x13b:
    lVar1 = param_3[1];
joined_r0x01086c28:
    if (lVar1 != 0) {
      sqlite3ExprDeleteNN(*puVar2);
      return;
    }
  }
  return;
}

