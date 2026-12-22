
undefined * sqlite3_compileoption_get(uint param_1)

{
  if (param_1 < 0x25) {
    return (&sqlite3azCompileOpt)[(int)param_1];
  }
  return (undefined *)0x0;
}

