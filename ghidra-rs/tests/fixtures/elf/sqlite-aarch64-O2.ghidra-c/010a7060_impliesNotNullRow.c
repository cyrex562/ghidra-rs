
undefined4 impliesNotNullRow(long param_1,undefined1 *param_2)

{
  int iVar1;
  undefined4 uVar2;
  long lVar3;
  
  if ((param_2[4] & 1) == 0) {
    uVar2 = 1;
    switch(*param_2) {
    case 0x2b:
    case 0x2d:
    case 0x31:
    case 0x32:
    case 0x33:
    case 0x9c:
    case 0xaa:
    case 0xab:
    case 0xae:
    case 0xb0:
      break;
    case 0x2c:
      if (*(short *)(param_1 + 0x24) != 0) {
        return 1;
      }
      if (*(long *)(param_2 + 0x10) == 0) {
        return 1;
      }
      walkExpr(param_1,*(long *)(param_2 + 0x10));
      if ((*(short *)(param_1 + 0x24) != 0) &&
         (lVar3 = *(long *)(param_2 + 0x18), *(undefined2 *)(param_1 + 0x24) = 0, lVar3 != 0)) {
        walkExpr(param_1);
      }
      goto LAB_010a716c;
    case 0x30:
      if (*(long *)(param_2 + 0x10) != 0) {
        iVar1 = walkExpr(param_1);
        uVar2 = 1;
        if (iVar1 == 2) {
          uVar2 = 2;
        }
      }
      break;
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x37:
    case 0x38:
    case 0x39:
      if (((**(char **)(param_2 + 0x10) == -0x5a) &&
          (lVar3 = *(long *)(*(char **)(param_2 + 0x10) + 0x40), lVar3 != 0)) &&
         (*(char *)(lVar3 + 0x3f) == '\x01')) {
        return 1;
      }
      if (((**(char **)(param_2 + 0x18) == -0x5a) &&
          (lVar3 = *(long *)(*(char **)(param_2 + 0x18) + 0x40), lVar3 != 0)) &&
         (*(char *)(lVar3 + 0x3f) == '\x01')) {
        return 1;
      }
    default:
      uVar2 = 0;
      break;
    case 0xa6:
      if (*(int *)(param_1 + 0x28) == *(int *)(param_2 + 0x2c)) {
        *(undefined2 *)(param_1 + 0x24) = 1;
        uVar2 = 2;
      }
    }
  }
  else {
LAB_010a716c:
    uVar2 = 1;
  }
  return uVar2;
}

