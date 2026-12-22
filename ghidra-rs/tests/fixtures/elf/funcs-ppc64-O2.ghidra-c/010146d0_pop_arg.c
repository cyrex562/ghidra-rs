
void pop_arg(arg *arg,wchar_t type,va_list *ap)

{
  va_list pcVar1;
  uintmax_t uVar2;
  uintmax_t *puVar3;
  
  if (type < L'\x12') {
    if (type < L'\r') {
      if (type < L'\v') {
        if (type != L'\t') {
          if (type != L'\n') {
            return;
          }
          pcVar1 = *ap;
          *ap = pcVar1 + 8;
          uVar2 = (uintmax_t)*(int *)(pcVar1 + 4);
          goto LAB_01014748;
        }
      }
      else {
        if (type == L'\v') {
          pcVar1 = *ap;
          *ap = pcVar1 + 8;
          uVar2 = (uintmax_t)*(uint *)(pcVar1 + 4);
          goto LAB_01014748;
        }
        if (type != L'\f') {
          return;
        }
      }
    }
    else {
      if (L'\x0e' < type) {
        if (type == L'\x0f') {
          pcVar1 = *ap;
          *ap = pcVar1 + 8;
          uVar2 = (uintmax_t)*(short *)(pcVar1 + 6);
        }
        else if (type == L'\x10') {
          pcVar1 = *ap;
          *ap = pcVar1 + 8;
          uVar2 = (uintmax_t)*(ushort *)(pcVar1 + 6);
        }
        else {
          if (type != L'\x11') {
            return;
          }
          pcVar1 = *ap;
          *ap = pcVar1 + 8;
          uVar2 = (uintmax_t)pcVar1[7];
        }
        goto LAB_01014748;
      }
      if ((type != L'\r') && (type != L'\x0e')) {
        return;
      }
    }
  }
  else if (type < L'\x16') {
    if (type < L'\x14') {
      if (type == L'\x12') {
        pcVar1 = *ap;
        *ap = pcVar1 + 8;
        uVar2 = (uintmax_t)(byte)pcVar1[7];
        goto LAB_01014748;
      }
      if (type != L'\x13') {
        return;
      }
    }
    else if ((type != L'\x14') && (type != L'\x15')) {
      return;
    }
  }
  else if (type < L'\x18') {
    if ((type != L'\x16') && (type != L'\x17')) {
      return;
    }
  }
  else if (((type != L'\x18') && (type != L'\x19')) && (type != L'\x1a')) {
    return;
  }
  puVar3 = (uintmax_t *)*ap;
  *ap = (va_list)(puVar3 + 1);
  uVar2 = *puVar3;
LAB_01014748:
  arg->i = uVar2;
  return;
}

