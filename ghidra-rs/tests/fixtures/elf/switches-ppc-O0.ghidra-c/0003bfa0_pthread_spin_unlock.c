
c_int pthread_spin_unlock(c_int *s)

{
  c_int cVar1;
  undefined4 in_register_00000018;
  char in_RESERVE;
  byte in_cr0;
  
                    /* Unresolved local var: c.pthread.SpinLock * spin@[???] */
  sync(1);
  do {
    if (in_RESERVE != '\0') {
      cVar1 = storeWordConditionalIndexed(0,0,CONCAT44(in_register_00000018,s));
      *s = cVar1;
      in_cr0 = 2;
    }
  } while (!(bool)(in_cr0 >> 1 & 1));
  return 0;
}

