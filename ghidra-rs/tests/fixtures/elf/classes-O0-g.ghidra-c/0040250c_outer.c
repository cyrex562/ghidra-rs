
int outer(int v)

{
  int iVar1;
  int v_local;
  Failure *f;
  
                    /* try { // try from 00402521 to 00402525 has its CatchHandler @ 0040252d */
  iVar1 = guarded(v);
  return iVar1;
}

