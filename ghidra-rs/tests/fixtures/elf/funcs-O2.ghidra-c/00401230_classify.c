
int classify(uint param_1)

{
  if (param_1 < 7) {
    return param_1 * 0xb + 10;
  }
  return -1;
}

