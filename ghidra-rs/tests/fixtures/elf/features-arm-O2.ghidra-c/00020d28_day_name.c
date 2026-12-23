
undefined * day_name(uint param_1)

{
  if (param_1 < 8) {
    return (&_Lswitch_table_day_name)[param_1];
  }
  return &DAT_0001076a;
}

