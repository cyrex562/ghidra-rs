
undefined1 * Catch_00401a43(void)

{
  int unaff_EBP;
  
  if (100 < **(int **)(unaff_EBP + -0x14)) {
                    /* WARNING: Subroutine does not return */
    _CxxThrowException((void *)0x0,(ThrowInfo *)0x0);
  }
  *(int *)(unaff_EBP + 8) = -**(int **)(unaff_EBP + -0x14);
  return &LAB_00401a58;
}

