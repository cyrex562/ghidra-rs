
/* WARNING: Control flow encountered bad instruction data */

void FUN_ram_01011fb0(char *param_1)

{
  int iVar1;
  undefined4 extraout_a0_hi;
  void *__ptr;
  
  iVar1 = printf(param_1);
  __ptr = malloc(CONCAT44(extraout_a0_hi,iVar1));
  free(__ptr);
                    /* WARNING: Bad instruction - Truncating control flow here */
  halt_baddata();
}

