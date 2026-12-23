
void juliandayFunc(long *param_1)

{
  int iVar1;
  int iVar2;
  double *pdVar3;
  long local_50;
  int iStack_48;
  int iStack_44;
  int local_40;
  int iStack_3c;
  int iStack_38;
  int iStack_34;
  double local_30;
  char local_28;
  char local_27;
  char local_26;
  char cStack_25;
  char local_24;
  
  iVar2 = isDate();
  if (iVar2 != 0) {
    return;
  }
  if (local_28 != '\0') goto LAB_010f11e4;
  if (local_26 == '\0') {
    iStack_44 = 1;
    iStack_48 = 2000;
    iVar2 = 1;
joined_r0x010f11c8:
    if (local_27 == '\0') {
      iVar1 = iStack_44 + 0xc;
      if (2 < iStack_44) {
        iVar1 = iStack_44;
      }
      iStack_48 = iStack_48 - (uint)(iStack_44 < 3);
      local_50 = (long)(((double)(int)(((iStack_48 * -0x147b >> 0x13) -
                                       (iStack_48 * -0x147b >> 0x1f)) +
                                       ((iStack_48 * 0x147b >> 0x15) - (iStack_48 * 0x147b >> 0x1f))
                                       + (iVar1 * 0x4ab51 + 0x4ab51) / 10000 + iVar2 +
                                         (iStack_48 * 0x8ead + 0xa445afcU) / 100 + 2) + -1524.5) *
                       86400000.0);
      if (cStack_25 != '\0') {
        local_50 = (long)(local_30 * 1000.0) + (long)iStack_3c * 3600000 + (long)iStack_38 * 60000 +
                   local_50;
        if (local_24 != '\0') {
          local_50 = local_50 + (long)iStack_34 * -60000;
        }
      }
      goto LAB_010f11e4;
    }
  }
  else if (0xffffc686 < iStack_48 - 10000U) {
    iVar2 = local_40;
    goto joined_r0x010f11c8;
  }
  local_50 = 0;
LAB_010f11e4:
  pdVar3 = (double *)*param_1;
  if (((ulong)pdVar3[1] & 0x2400) != 0) {
    vdbeMemClearExternAndSetNull(pdVar3);
  }
  *pdVar3 = (double)local_50 / 86400000.0;
  *(undefined2 *)(pdVar3 + 1) = 8;
  return;
}

