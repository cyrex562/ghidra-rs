
i64 __negdi2(i64 a)

{
  return CONCAT44(-((int)((ulonglong)a >> 0x20) + (uint)((int)a != 0)),-(int)a);
}

