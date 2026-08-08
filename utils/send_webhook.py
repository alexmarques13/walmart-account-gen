import asyncio
import json

import wreq

from utils.tools import rnet_client, send_request

embed = {
  "content": None,
  "embeds": [
    {
      "title": "Price List for Custom Jobs",
      "description": "These are base prices, they might increase or decrease depending on complexity of "
                     "target websites, and number of websites. I can work on a wide range of jobs, "
                     "these are just the most sought out solutions.",
      "color": 5814783,
      "fields": [
        {
          "name": "Checkout Bot",
          "value": "$2,500"
        },
        {
          "name": "Monitor Script",
          "value": "$300"
        }
      ],
      "footer": {
        "text": "Prices in USD."
      }
    }
  ],
  "attachments": []
}


async def send_webhook(url: str | None, file_content: str | None = None, filename: str = "traceback.txt"):
    """
    Light Blue: 11393254 (Hex: #ADD8E6)
    Light Green: 9498256 (Hex: #90EE90)
    """
    webhook_client = rnet_client(
        # proxy='http://localhost:8888', verify=False
    )

    # Send to provided URL if exists
    if file_content:
        # Use multipart upload with file attachment for Discord webhooks
        payload_part = wreq.Part(
            name="payload_json",
            value=json.dumps(embed),
            mime="application/json"
        )
        file_part = wreq.Part(
            name="file",
            value=file_content,
            filename=filename,
            mime="text/plain"
        )
        multipart = wreq.Multipart(payload_part, file_part)

        task = send_request(
            webhook_client,
            url=url,
            method='POST',
            headers={},
            multipart=multipart,
            good_statuses=[200, 204]
        )
    else:
        task = send_request(
            webhook_client,
            url=url,
            method='POST',
            json_body=embed,
            good_statuses=[200, 204],
            headers={"Content-Type": "application/json"}
        )

    await task


if __name__ == "__main__":
    asyncio.run(send_webhook(url='https://discord.com/api/webhooks/1477310343393972446/0aW0pK1ftMXRBrKyoDooRGG73GdMuwF5sSWDCGy0xUsjKJaxQgBBkAx4tjniKYvSIXTv'))
