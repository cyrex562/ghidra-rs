
/* outer(int) */

undefined4 outer(int param_1)

{
  undefined4 uVar1;
  
                    /* try { // try from 010216d4 to 010216db has its CatchHandler @ 010216ec */
  uVar1 = guarded(param_1);
  return uVar1;
}

