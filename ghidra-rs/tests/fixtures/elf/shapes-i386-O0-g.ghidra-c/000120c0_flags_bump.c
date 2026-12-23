
/* WARNING: Unknown calling convention */

int flags_bump(flags *f)

{
  f->count = f->count + 1;
  if (4000 < f->count) {
    f->ready = 0;
  }
  return f->count;
}

