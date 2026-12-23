
void copy_upper(char *dst,char *src)

{
  char cVar1;
  size_t sVar2;
  char *src_local;
  char *dst_local;
  size_t i;
  size_t n;
  
  sVar2 = strlen(src);
  for (i = 0; i <= sVar2; i = i + 1) {
    if ((src[i] < 'a') || ('z' < src[i])) {
      cVar1 = src[i];
    }
    else {
      cVar1 = src[i] + -0x20;
    }
    dst[i] = cVar1;
  }
  return;
}

