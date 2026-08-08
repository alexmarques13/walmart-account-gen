import ast
import csv
import io
import json
from dataclasses import dataclass, fields
from typing import Literal


@dataclass
class TaskInfo:
    task_id: str = None
    email: str = None
    password: str = None
    first_name: str = None
    last_name: str = None
    phone_number: str = None
    gender: Literal["male", "female"] = None
    dob: str = None
    country: str = None
    full_country: str = None
    state: str = None
    city: str = None
    address: str = None
    postal_code: str = None
    raw_proxy: list[str] = None
    ip: str = None
    tz: str = None
    locale: str = None
    browser: str = None
    accept_lang: str = None
    lat: float = None
    lon: float = None
    card_number: str = None
    card_exp: str = None
    card_cvv: str = None
    verified_number: bool = False

    def __str__(self):
        return json.dumps(self.__dict__, indent=4, ensure_ascii=False)

    def to_csv(self):
        out = ''
        for key, v in self.__dict__.items():
            if key in ['full_country', 'task_id']:
                continue
            out += f'"{v}",'
        out = out[:-1] + "\n"
        return out

    @classmethod
    def from_row(cls, row_str: str):
        # 1. Parse the CSV string properly (handles commas inside quotes)
        f = io.StringIO(row_str)
        reader = csv.reader(f, quoting=csv.QUOTE_ALL)
        try:
            row_values = next(reader)
        except StopIteration:
            return cls()

        # 2. Map values to field names
        field_names = [f.name for f in fields(cls)]
        data = dict(zip(field_names, row_values))

        # 3. SPECIAL HANDLING: Convert string representation of list back to list
        if data.get('raw_proxy'):
            try:
                # ast.literal_eval safely evaluates a string containing a Python literal
                data['raw_proxy'] = ast.literal_eval(data['raw_proxy'])
            except (ValueError, SyntaxError):
                # Fallback if the data is corrupted or None
                data['raw_proxy'] = []

        # 4. Handle 'None' string conversion (optional but recommended)
        # Because csv writes None as the string "None", you might want to revert that
        for k, v in data.items():
            if v == 'None':
                data[k] = None

        return cls(**data)


@dataclass
class Stats:
    client_cache_time: float = 0
    get_data_token_time: float = 0
    get_xsrf_time: float = 0
    xsrf_and_data_token_time: float = 0
    recap_cache_time: float = 0
    put_cart_time: float = 0
    checkout_time: float = 0

    def __str__(self):
        self.sum_checkout_time()
        out = [f'{key} = {val}' for key, val in self.__dict__.items()]
        return '\n'.join(out)

    def sum_checkout_time(self):
        if self.checkout_time == 0:
            self.checkout_time = (self.client_cache_time + self.xsrf_and_data_token_time
                                  + self.recap_cache_time + self.put_cart_time)


if __name__ == '__main__':
    # stats = Stats(1, 1, 1, 1, 1, 1)
    # stats.client_cache_time = 1234567890
    # print(f'{stats=}\nstats = {stats}')
    task_info = TaskInfo()
    out = ''
    for k in task_info.__dict__.keys():
        out += f'"{k}",'
    print(out)
    print(task_info.to_csv())
    # task_info = TaskInfo.from_row('''"colette_evrard1992@ilovelatina.xyz","^0Hwy@pN*48l","Colette","Evrard","0619249701","female","11041992","FR","Occitanie","Tournefeuille","31170","['res-eu.bypassproxies.com', '9999', 'boxmknbmjglejer206335-region-fr-session-B184ykKFFfZe-sessTime-60', 'eanqyukfra']","91.169.126.90","Europe/Paris","fr-FR","chrome","fr-FR,fr;q=0.9","43.5887","1.3192"''')
    # print(task_info)