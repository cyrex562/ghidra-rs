
bool impliesNotNullRow(long param_1,byte *param_2)

{
  long lVar1;
  int iVar2;
  byte bVar3;
  
  if ((param_2[4] & 1) != 0) {
    return true;
  }
  bVar3 = *param_2;
  if (bVar3 < 0x3a) {
    if (bVar3 < 0x2b) {
      return false;
    }
    switch(bVar3) {
    case 0x2b:
    case 0x2d:
    case 0x31:
    case 0x32:
    case 0x33:
      break;
    case 0x2c:
      if (((*(short *)(param_1 + 0x24) == 0) && (*(long *)(param_2 + 0x10) != 0)) &&
         ((walkExpr(), *(short *)(param_1 + 0x24) != 0 &&
          (*(undefined2 *)(param_1 + 0x24) = 0, *(long *)(param_2 + 0x18) != 0)))) {
        walkExpr();
      }
      break;
    case 0x2e:
    case 0x2f:
      return false;
    case 0x30:
      if ((*(long *)(param_2 + 0x10) != 0) && (iVar2 = walkExpr(), iVar2 == 2)) {
        return (bool)2;
      }
      break;
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x37:
    case 0x38:
    case 0x39:
      if (((**(char **)(param_2 + 0x10) != -0x5a) ||
          (lVar1 = *(long *)(*(char **)(param_2 + 0x10) + 0x40), lVar1 == 0)) ||
         (*(char *)(lVar1 + 0x3f) != '\x01')) {
        if (**(char **)(param_2 + 0x18) != -0x5a) {
          return false;
        }
        lVar1 = *(long *)(*(char **)(param_2 + 0x18) + 0x40);
        if (lVar1 == 0) {
          return false;
        }
        return *(char *)(lVar1 + 0x3f) == '\x01';
      }
      break;
    default:
      goto switchD_0042084f_default;
    }
    return true;
  }
  bVar3 = bVar3 + 100;
  if (bVar3 < 0x15) {
    if ((1L << (bVar3 & 0x3f) & 0x14c001U) == 0) {
      if (bVar3 != 10) {
        return false;
      }
      if (*(int *)(param_1 + 0x28) == *(int *)(param_2 + 0x2c)) {
        *(undefined2 *)(param_1 + 0x24) = 1;
        return (bool)2;
      }
    }
    return true;
  }
switchD_0042084f_default:
  return false;
}

