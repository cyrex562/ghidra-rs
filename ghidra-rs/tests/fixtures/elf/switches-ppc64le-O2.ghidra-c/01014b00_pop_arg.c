
void pop_arg(arg *arg,wchar_t type,va_list *ap)

{
  char *pcVar1;
  uintmax_t uVar2;
  uintmax_t *puVar3;
  int *piVar4;
  byte *pbVar5;
  uint *puVar6;
  ushort *puVar7;
  short *psVar8;
  
  if (type < L'\x12') {
    if (type < L'\r') {
      if (type < L'\v') {
        if (type != L'\t') {
          if (type != L'\n') {
            return;
          }
          piVar4 = (int *)*ap;
          *ap = (va_list)(piVar4 + 2);
          uVar2 = (uintmax_t)*piVar4;
          goto LAB_01014b78;
        }
      }
      else {
        if (type == L'\v') {
          puVar6 = (uint *)*ap;
          *ap = (va_list)(puVar6 + 2);
          uVar2 = (uintmax_t)*puVar6;
          goto LAB_01014b78;
        }
        if (type != L'\f') {
          return;
        }
      }
    }
    else {
      if (L'\x0e' < type) {
        if (type == L'\x0f') {
          psVar8 = (short *)*ap;
          *ap = (va_list)(psVar8 + 4);
          uVar2 = (uintmax_t)*psVar8;
        }
        else if (type == L'\x10') {
          puVar7 = (ushort *)*ap;
          *ap = (va_list)(puVar7 + 4);
          uVar2 = (uintmax_t)*puVar7;
        }
        else {
          if (type != L'\x11') {
            return;
          }
          pcVar1 = *ap;
          *ap = pcVar1 + 8;
          uVar2 = (uintmax_t)*pcVar1;
        }
        goto LAB_01014b78;
      }
      if ((type != L'\r') && (type != L'\x0e')) {
        return;
      }
    }
  }
  else if (type < L'\x16') {
    if (type < L'\x14') {
      if (type == L'\x12') {
        pbVar5 = (byte *)*ap;
        *ap = (va_list)(pbVar5 + 8);
        uVar2 = (uintmax_t)*pbVar5;
        goto LAB_01014b78;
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
LAB_01014b78:
  arg->i = uVar2;
  return;
}

