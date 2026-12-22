
/* WARNING: Control flow encountered bad instruction data */

void FUN_ram_01011f90(char *param_1,char *param_2)

{
  int iVar1;
  undefined4 extraout_a0_hi;
  char *__format;
  undefined4 extraout_a0_hi_00;
  void *__ptr;
  
  iVar1 = strcmp(param_1,param_2);
  __format = (char *)strlen((char *)CONCAT44(extraout_a0_hi,iVar1));
  iVar1 = printf(__format);
  __ptr = malloc(CONCAT44(extraout_a0_hi_00,iVar1));
  free(__ptr);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}

