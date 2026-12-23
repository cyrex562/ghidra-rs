
ulonglong mod64(ulonglong a,ulonglong b)

{
  ulonglong b_local;
  ulonglong a_local;
  
  if (b != 0) {
    a = a % b;
  }
  return a;
}

