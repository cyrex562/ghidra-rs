
ulonglong mod64(ulonglong a,ulonglong b)

{
  if (b != 0) {
    a = a % b;
  }
  return a;
}

