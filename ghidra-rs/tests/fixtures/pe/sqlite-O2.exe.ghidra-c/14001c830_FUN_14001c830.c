
longlong FUN_14001c830(longlong param_1)

{
  longlong lVar1;
  
  if (param_1 == 0) {
    return 0;
  }
  do {
    do {
      lVar1 = param_1;
      param_1 = lVar1 + -1;
    } while (*(char *)(lVar1 + -1) != '\0');
  } while (((*(char *)(lVar1 + -2) != '\0') || (*(char *)(lVar1 + -3) != '\0')) ||
          (*(char *)(lVar1 + -4) != '\0'));
  return lVar1;
}

