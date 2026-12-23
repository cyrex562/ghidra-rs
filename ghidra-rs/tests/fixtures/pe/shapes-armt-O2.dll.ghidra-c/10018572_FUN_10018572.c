
uint FUN_10018572(void)

{
  uint uVar1;
  double in_d0;
  
  if (NAN(in_d0)) {
    uVar1 = 0;
  }
  else {
    uVar1 = (uint)((ulonglong)in_d0 >> 0x20) & 0x7fffffff;
    if (uVar1 < 0x408ff000) {
      if (0x3c8fffff < uVar1) {
LAB_10017974:
        uVar1 = FUN_100067a0(SUB84(in_d0 + 26388279066624.0,0) + 0x80 >> 8);
        return uVar1;
      }
      uVar1 = SUB84(in_d0 + 1.0,0);
    }
    else if (((longlong)in_d0 < 0) || (uVar1 < 0x40900000)) {
      if (uVar1 < 0x7ff00000) {
        if ((-1 < (longlong)in_d0) || (uVar1 = 0, -1075.0 < in_d0)) goto LAB_10017974;
      }
      else {
        uVar1 = SUB84(-1.0 / in_d0,0);
      }
    }
    else {
      uVar1 = SUB84(in_d0 * 8.98846567431158e+307,0);
    }
  }
  return uVar1;
}

