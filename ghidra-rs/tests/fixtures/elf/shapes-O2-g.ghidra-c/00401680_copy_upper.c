
void copy_upper(char *dst,char *src)

{
  char cVar1;
  size_t sVar2;
  size_t sVar3;
  
  sVar2 = strlen(src);
                    /* Unresolved local var: size_t i@[???] */
  sVar3 = 0;
  while( true ) {
    cVar1 = src[sVar3];
    if ((byte)(cVar1 + 0x9fU) < 0x1a) {
      cVar1 = cVar1 + -0x20;
    }
    dst[sVar3] = cVar1;
    if (sVar3 == sVar2) break;
    sVar3 = sVar3 + 1;
  }
  return;
}

