
void __fastcall FUN_004027e0(uint param_1)

{
  if (((byte)DAT_00405090 & 0x20) == 0) {
    vcvtuqq2pd_avx512vl(ZEXT416(param_1));
    return;
  }
  return;
}

