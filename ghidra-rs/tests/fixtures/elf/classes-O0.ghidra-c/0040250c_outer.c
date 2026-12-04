
/* outer(int) */

undefined4 outer(int param_1)

{
  undefined4 uVar1;
  
                    /* try { // try from 00402521 to 00402525 has its CatchHandler @ 0040252d */
  uVar1 = guarded(param_1);
  return uVar1;
}

