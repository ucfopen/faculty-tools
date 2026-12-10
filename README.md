[![Build Status](https://travis-ci.org/ucfopen/faculty-tools.svg?branch=master)](https://travis-ci.org/ucfopen/faculty-tools)
[![Coverage Status](https://coveralls.io/repos/github/ucfopen/faculty-tools/badge.svg?branch=master)](https://coveralls.io/github/ucfopen/faculty-tools?branch=master)
[![Join UCF Open Slack Discussions](https://badgen.net/badge/icon/ucfopen?icon=slack&label=slack&color=pink)](https://dl.ucf.edu/join-ucfopen)

[![Build Status](https://github.com/ucfopen/quiz-extensions/actions/workflows/run-tests.yml/badge.svg)](https://github.com/ucfopen/quiz-extensions/actions/workflows/run-tests.yml/)
[![Coverage Status](https://codecov.io/gh/ucfopen/quiz-extensions/branch/master/graph/badge.svg?token=7MfeVsKdxc)](https://codecov.io/gh/ucfopen/quiz-extensions)
[![Join UCF Open Slack Discussions](https://badgen.net/badge/icon/ucfopen?icon=slack&label=slack&color=pink)](https://dl.ucf.edu/join-ucfopen)

# Table of Contents

- [Installation](#installation)
  - [Download the Repository](#download-the-repository)
  - [Environment Variables](#environment-variables)
  - [Config](#config)
  - [Run Database Migrations](#run-database-migrations)
- [Proxying](#proxying)
  - [Ngrok](#ngrok)
- [LTI 1.3 Configuration and Installation](#lti-13-configuration-and-installation)
  - [Key Generation](#key-generation)
  - [Tool Registration](#tool-registration)
    - [Begin Registration](#begin-registration)
    - [Create Developer LTI Key / Get Client ID](#create-developer-lti-key--get-client-id)
    - [Finish Registration](#finish-registration)
    - [Create OAuth2 API Key](#create-oauth2-api-key)
  - [Deploy to an Account or Course](#deploy-to-an-account-or-course)
  - [Wrapping Up](#wrapping-up)
- [Tool Whitelist](#whitelist-)
- [Acknowledgements](#acknowledgements)
- [Contact Us](#contact-us)

## Installation

### Download the Repository

```sh
git clone git@github.com:ucfopen/faculty-tools.git
```

Switch into the new directory

```sh
cd faculty-tools
```

### Environment Variables

Create the .env file from the template:

```sh
cp .env.template .env
```

Fill in the .env file:
- `BASE_CANVAS_SERVER_URL` should be set to your canvas server's URL.
- `DATABASE_URI` should be set to your MySQL connection string.
- `SECRET_KEY`: A secret key used by Flask for signing LTI 1.3 deployments. If you need help making a secure key, see [Create a Secret Key for Flask](https://gist.github.com/Thetwam/00db8de982d0202ece2420a87065c525) for instructions.
- `OAUTH2_URI`, `OAUTH2_ID`, and `OAUTH2_KEY` will be filled in later, after creating your API key.

### Run Database Migrations

This tool uses a database to manage LTI 1.3 keys, registrations, and deployments. Create the tables by running migrations with the following command:

```sh
make migrate-run
```

## Running Server

We use Docker to run the server. The `Makefile` contains several commands to make running and managing containers easier.

To run in attached mode, use:

```sh
make start-attached
```

To run in daemon mode, use:

```sh
make start
```

To stop the server, use:
```sh
make stop
```

To view the container logs, use:
```sh
make logs
```

<!-- Use `make help` to see all your options! -->

## Proxying

When running this tool locally, you will need the app to serve over HTTPS. This can be done by creating SSL Certs or via proxying:

### Ngrok

Note: Sometimes due to firewall or network settings, you may need to use a tool such as Ngrok to have your application be reached by a third party like Canvas (usually in local development when hosting from own computer).

To do so, make sure you have Ngrok installed. Once installed you will need to follow the process to authenticate Ngrok so that you can run Ngrok with https. Go to the Ngrok site, create a free account, and it will give you an authtoken as well as a command to authenticate ngrok in your terminal.

Once Ngrok is set up, you can start the service by running the command below. This creates a new address that you will use and forwards traffic from this to the localhost docker container that you are using.

```bash
ngrok http 9001
```

## LTI 1.3 Configuration and Installation

### Key Generation

As part of the LTI 1.3 process, this tool uses a public and private keypair. To generate a new keypair, use the command below. The first time you generate keys, choose the option to create a new key set. Later, this key set will be associated with a registration of the tool into a platform.

```sh
make generate-keys
```

Take note of the ID of the key set that was created or used. You will need this value later.

If you create additional keys in the future, you may create new key sets or add the key to an existing key set. Note that currently this tool only uses the first key in a given keyset.

### Tool Registration

#### Begin Registration

To register as an LTI 1.3 tool into a platform (such as Canvas), run the following command:

```sh
make register
```

If you're using a Canvas instance hosted by Instructure, select the corresponding platform (prod, test, or beta). If you're using a self hosted instance, select "Other Canvas Platform" and copy-paste the server's url. Be sure to remove any extra paths or trailing slashes.

You will be prompted to enter a Client ID. The next section will explain how to get the Client ID from Canvas.

#### Create Developer LTI Key / Get Client ID

Go to your Canvas instance and log in with your account. Make sure you have admin privileges to create a developer key.

Now click on the Admin tab of the ribbon and click the account name where you would like to install your tool. In the navigation menu on the left, select "Developer Keys".

On the "Account" tab, click "+ Developer Key" and select "+ LTI Key". Change the key name, following the syntax: "{Your first name} - Quiz Extensions". Set the owner email to your work email.

If installing an Instructure-hosted instance of this tool (or one that is otherwise publically accessible), select "Enter URL" and paste the full URL to the LTI Config page. (e.g. https://your-tool-domain/quiz-extensions/lticonfig)

If installing a **self-hosted** instance of this tool, select "Paste JSON" in the method selection menu. Post the JSON from before (e.g. [https://use-your-unique-number-here.ngrok-free.app/quiz-extensions/lticonfig](https://ngrok.com) if running locally with ngrok) in the textbox that appears.

Save the developer key.

Enable the key by changing the State to "On".

Copy the number formatted as "1000000000XXXX" in the details column for the new key you created. This is the tool's Client ID.

#### Finish Registration

Paste the Client ID into the registration script.

Note that Client IDs must be unique for a given issuer and cannot be used multiple times. If you have already registered a Client ID, you do not need to make an additional registration and can make multiple deployments with the existing registration.

Select which key set you would like to use. Ideally, this will be the one you created earlier in the process.

#### Create OAuth2 API Key
As above, create a developer key, this time selecting the "+ API Key" option in the key creation menu. Name the key "{your name} - API Key" and set the owner email to yours. Set the redirect URI to your OAuth2 URI. (If you're self-hosting, this should be [https://use-your-unique-number-here.ngrok-free.app/quiz-extensions/oauthlogin](https://ngrok.com))

After creating the API key, update your .env file: set `OAUTH2_URI` to the redirect URI used in key creation and set `OAUTH2_ID` and `OAUTH2_KEY` to the ID (1000...) and key (click the "Show key" button below the ID) in the details column.

### Deploy to an Account or Course

Head to the Canvas Course or Account you want to install the LTI in. Navigate to the Settings tab and click on "Apps". Here, create a new App with the blue "+ App" button and set the configuration type to "By Client ID". Paste in the number copied from before.

In the new app, click the gear icon and then click "Deployment ID". Copy this deployment ID.

Run the following command:

```sh
make deploy
```

Select which registration you'd like to use for this deployment. Ideally, it will be the one you created in the previous section.

When prompted, paste the deployment ID from Canvas.

## The Tool Whitelist
Copy the whitelist.json template:
```sh
cp whitelist.json.template whitelist.json
```

For each tool you wish to display, add an entry to the whitelist.json file with the following format:
```js
{
    // The name of the tool from within the Settings page
    "name": "Installed Tool Name",
    // The unique tool id, not currently used
    "tool_id": "tool_id",
    // Allows viewable name to be different from installed name, ie: Attendance vs. RollCall
    "display_name": "Name to Display",
    // Short description of the tool to be displayed to the user
    "desc": "Tool Description",
    // Filename of screenshot. Must be in static/img/screenshots
    "screenshot": "screenshot.png",
    // Filename of logo. Must be in static/img/logos
    "logo": "logo.svg",
    // Link to the tool's documentation. Appears as the Learn More button
    "docs_url": "https://example.com/tool/docs/",
    // Turns off/on launch button inside Faculty Tools - Useful for docs
    "is_launchable": true,
    // What category to put the tool in. Options: Course Tool, Assignment Editor, Rich Content Editor
    "category": "Course Tool",
    // For future use
    "filter_by": ["all"],
    "allowed_roles": [""],
},
```

### Wrapping up

Faculty Tools is now configured and installed! Go to the course or account in Canvas where you installed the tool and find your tool in the Course Navigation or Account Navigation. Click on the tool to launch it.

## Acknowledgements:

- 1EdTech's [LTI 1.3 Specification](https://www.imsglobal.org/spec/lti/v1p3)
- University of Central Florida's
  - [canvasapi](https://github.com/ucfopen/canvasapi)
- [pylti1.3](https://github.com/dmitry-viskov/pylti1.3)
