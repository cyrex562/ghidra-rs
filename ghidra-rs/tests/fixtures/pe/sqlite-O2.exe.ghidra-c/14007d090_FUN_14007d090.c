
char FUN_14007d090(longlong param_1,undefined1 *param_2)

{
  longlong lVar1;
  char cVar2;
  uint uVar3;
  
  cVar2 = '\x01';
  if ((param_2[4] & 1) == 0) {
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
      if ((*(short *)(param_1 + 0x24) == 0) && (*(longlong *)(param_2 + 0x10) != 0)) {
        FUN_14007c080(param_1,*(longlong *)(param_2 + 0x10));
        if (*(short *)(param_1 + 0x24) != 0) {
          *(undefined2 *)(param_1 + 0x24) = 0;
          if (*(longlong *)(param_2 + 0x18) != 0) {
            FUN_14007c080(param_1,*(longlong *)(param_2 + 0x18));
          }
        }
        cVar2 = '\x01';
      }
      break;
    case 0x30:
      if (*(longlong *)(param_2 + 0x10) != 0) {
        uVar3 = FUN_14007c080(param_1,*(longlong *)(param_2 + 0x10));
        cVar2 = (uVar3 == 2) + '\x01';
      }
      break;
    case 0x34:
    case 0x35:
    case 0x36:
    case 0x37:
    case 0x38:
    case 0x39:
      if (((**(char **)(param_2 + 0x10) == -0x5a) &&
          (lVar1 = *(longlong *)(*(char **)(param_2 + 0x10) + 0x40), lVar1 != 0)) &&
         (*(char *)(lVar1 + 0x3f) == '\x01')) {
        return '\x01';
      }
      if (((**(char **)(param_2 + 0x18) == -0x5a) &&
          (lVar1 = *(longlong *)(*(char **)(param_2 + 0x18) + 0x40), lVar1 != 0)) &&
         (*(char *)(lVar1 + 0x3f) == '\x01')) {
        return '\x01';
      }
    default:
      cVar2 = '\0';
      break;
    case 0xa6:
      if (*(int *)(param_1 + 0x28) == *(int *)(param_2 + 0x2c)) {
        *(undefined2 *)(param_1 + 0x24) = 1;
        cVar2 = '\x02';
      }
    }
  }
  return cVar2;
}

