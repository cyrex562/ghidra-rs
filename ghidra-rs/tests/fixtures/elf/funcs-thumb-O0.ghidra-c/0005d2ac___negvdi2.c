
i64 __negvdi2(i64 a)

{
  code *pcVar1;
  
                    /* Unresolved local var: u64 N@[???]
                       Unresolved local var: i64 min@[???] */
  if (a == -0x8000000000000000) {
                    /* WARNING: Does not return */
    pcVar1 = (code *)software_udf(0xfdee,0x5d2cc);
    (*pcVar1)();
  }
  return CONCAT44(-((int)((ulonglong)a >> 0x20) + (uint)((int)a != 0)),-(int)a);
}

