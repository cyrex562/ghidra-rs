
int guarded(int v)

{
  int iVar1;
  int v_local;
  Failure *f;
  
                    /* try { // try from 00402493 to 00402497 has its CatchHandler @ 0040249f */
  iVar1 = risky(v);
  return iVar1;
}

