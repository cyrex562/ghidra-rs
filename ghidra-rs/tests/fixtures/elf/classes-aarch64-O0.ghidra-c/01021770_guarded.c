
/* guarded(int) */

undefined4 guarded(int param_1)

{
  undefined4 uVar1;
  
                    /* try { // try from 01021784 to 0102178b has its CatchHandler @ 0102179c */
  uVar1 = risky(param_1);
  return uVar1;
}

