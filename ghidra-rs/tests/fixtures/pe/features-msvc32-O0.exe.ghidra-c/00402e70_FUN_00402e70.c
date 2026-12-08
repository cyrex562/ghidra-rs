
void __fastcall FUN_00402e70(uint param_1)

{
  if (((byte)DAT_00405110 & 0x20) == 0) {
    vcvtuqq2pd_avx512vl(ZEXT416(param_1));
    return;
  }
  return;
}

