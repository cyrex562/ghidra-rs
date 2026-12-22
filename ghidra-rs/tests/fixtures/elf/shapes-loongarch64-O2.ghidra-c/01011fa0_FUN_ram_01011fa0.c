
/* WARNING: Control flow encountered bad instruction data */

void FUN_ram_01011fa0(char *param_1)

{
  int iVar1;
  char *__format;
  undefined4 extraout_a0_hi;
  void *__ptr;
  
  __format = (char *)strlen(param_1);
  iVar1 = printf(__format);
  __ptr = malloc(CONCAT44(extraout_a0_hi,iVar1));
  free(__ptr);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}

