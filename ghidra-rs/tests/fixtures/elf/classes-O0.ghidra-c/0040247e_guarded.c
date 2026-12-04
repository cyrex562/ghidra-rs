
/* guarded(int) */

undefined4 guarded(int param_1)

{
  undefined4 uVar1;
  
                    /* try { // try from 00402493 to 00402497 has its CatchHandler @ 0040249f */
  uVar1 = risky(param_1);
  return uVar1;
}

