
void copy_upper(char *dst,char *src)

{
  char cVar1;
  size_t sVar2;
  ulong local_30;
  
                    /* Unresolved local var: size_t n@[DW_OP_breg31(sp): +24] */
  sVar2 = strlen(src);
                    /* Unresolved local var: size_t i@[DW_OP_breg31(sp): +16] */
  for (local_30 = 0; local_30 <= sVar2; local_30 = local_30 + 1) {
    if (((byte)src[local_30] < 0x61) || (0x7a < (byte)src[local_30])) {
      cVar1 = src[local_30];
    }
    else {
      cVar1 = src[local_30] + -0x20;
    }
    dst[local_30] = cVar1;
  }
  return;
}

