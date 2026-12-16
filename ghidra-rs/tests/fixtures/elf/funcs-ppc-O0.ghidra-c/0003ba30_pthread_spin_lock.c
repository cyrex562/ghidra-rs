
c_int pthread_spin_lock(c_int *s)

{
  c_int cVar1;
  bool bVar2;
  undefined4 in_register_00000018;
  char in_RESERVE;
  
                    /* Unresolved local var: c.pthread.SpinLock * spin@[???] */
  bVar2 = false;
  if (*s == 0) {
    if (in_RESERVE != '\0') {
      cVar1 = storeWordConditionalIndexed(0x10,0,CONCAT44(in_register_00000018,s));
      *s = cVar1;
    }
    bVar2 = true;
    sync(1);
  }
  while (!bVar2) {
    bVar2 = false;
    if (*s == 0) {
      if (in_RESERVE != '\0') {
        cVar1 = storeWordConditionalIndexed(0x10,0,CONCAT44(in_register_00000018,s));
        *s = cVar1;
      }
      bVar2 = true;
      sync(1);
    }
  }
  return 0;
}

