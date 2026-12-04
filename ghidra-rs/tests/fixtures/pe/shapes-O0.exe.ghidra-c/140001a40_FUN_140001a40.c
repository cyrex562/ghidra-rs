
ulonglong FUN_140001a40(ulonglong param_1,ulonglong param_2)

{
  ulonglong local_20;
  
  if (param_2 == 0) {
    local_20 = param_1;
  }
  else {
    local_20 = param_1 % param_2;
  }
  return local_20;
}

